"""Проверка двух пользователей через API, HTTPS и независимо запущенные клиенты."""
from hashlib import sha256
import json
from pathlib import Path
import shlex
from tempfile import TemporaryDirectory
import time
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import yaml

from tools.podman_e2e import aio, panel_surface, subscription_probe, topology
from ..pilot import receipt


def expected(names, restricted, pack):
    result = []
    for node in names:
        domain = node['dial']
        result.append(('vless', domain, '443', node['reality'], 'firefox', 'reality', 'tcp', '', ''))
        if not restricted:
            result.append(('vless', domain, '443', domain, 'firefox', 'tls', 'xhttp', '/xhttp-down/', ''))
            result.append(('hysteria2', domain, '443', domain, '', 'tls', 'hysteria', '', ''))
            if pack in (2, 4):
                result.append(('vless', node['vision'], '443', node['vision'], 'firefox', 'tls', 'tcp', '', ''))
            if pack in (3, 4):
                result.append(('vless', domain, '443', domain, 'firefox', 'tls', 'ws', '/ws', ''))
                result.append(('trojan', domain, '443', domain, 'firefox', 'tls', 'grpc', '', 'trojan-grpc'))
    return sorted(result)


def validate(host, folder, wanted, facts):
    def body(name):
        return (folder / (name + '.payload')).read_text()

    raw = body('xray-json')
    _, configs = subscription_probe.load_profiles(raw)
    xray = [subscription_probe.outbound_identity(row) for row in subscription_probe.proxy_outbounds(configs)]
    links = subscription_probe.share_links(subscription_probe.decode_share_list(body('base64')))
    imported = [subscription_probe.link_identity(subscription_probe.parse_link(link)) for link in links]
    facts.update(expected=len(wanted), xray=len(xray), links=len(imported))
    if None in xray or sorted(xray) != wanted or sorted(imported) != wanted:
        facts['mismatch'] = {key: [i for i in range(9) if sorted(row[i] for row in rows if row)
                                  != sorted(row[i] for row in wanted)] for key, rows in (('xray', xray), ('base64', imported))}
        raise AssertionError('Состав Xray или ссылок не соответствует правам')
    credentials = set()
    for link in links:
        parsed = urlsplit(link)
        account = parsed.username
        if not account:
            raise AssertionError('У ссылки нет учётных данных')
        credentials.add(account)
        for value in parse_qs(parsed.query).get('host', []):
            if value != parsed.hostname:
                raise AssertionError('У ссылки другой Host')
    for row in subscription_probe.proxy_outbounds(configs):
        settings = row['streamSettings']
        account = row['settings']
        if row['protocol'] == 'hysteria':
            value = settings['hysteriaSettings']['auth']
        elif row['protocol'] == 'vless':
            if 'vnext' in account:
                server, = account['vnext']
                account, = server['users']
            value = account['id']
        else:
            if 'servers' in account:
                account, = account['servers']
            value = account['password']
        if value not in credentials:
            raise AssertionError('В Xray присутствуют чужие учётные данные')
        address = subscription_probe.outbound_identity(row)[1]
        options = settings.get(settings.get('network', '') + 'Settings', {})
        authority = options.get('authority') or options.get('host') or options.get('headers', {}).get('Host')
        if (authority or address) != address:
            raise AssertionError('Неверный Host Xray')
    clash = yaml.safe_load(body('clash'))
    trojan = [row for row in wanted if row[0] == 'trojan']
    clash_rows = clash['proxies'] or []
    facts['clash'] = len(clash_rows)
    if sorted((row['type'], row['server'], str(row['port'])) for row in clash_rows) != sorted(row[:3] for row in trojan):
        raise AssertionError('Состав Clash не соответствует разрешённым Trojan')
    mihomo = yaml.safe_load(body('mihomo'))['proxies']
    facts['mihomo'] = len(mihomo)
    for row in mihomo + clash_rows:
        if (row.get('uuid') or row.get('password')) not in credentials:
            raise AssertionError('В YAML присутствуют чужие учётные данные')
        options = row.get(row.get('network', '') + '-opts', {})
        authority = options.get('host') or options.get('headers', {}).get('Host')
        if authority and authority != row['server']:
            raise AssertionError('Неверный Host YAML')
    actual = []
    for row in mihomo:
        protocol = row['type']
        address = row['server']
        network = 'hysteria' if protocol == 'hysteria2' else row.get('network', 'tcp')
        actual.append((protocol, address, str(row['port']), row.get('servername') or row.get('sni') or address,
                       '' if protocol == 'hysteria2' else row.get('client-fingerprint', ''),
                       'reality' if 'reality-opts' in row else 'tls',
                       network, row.get(network + '-opts', {}).get('path', ''),
                       row.get('grpc-opts', {}).get('grpc-service-name', '')))
    if sorted(actual) != wanted:
        facts['mihomo_mismatch'] = [i for i in range(9) if sorted(row[i] for row in actual) != sorted(row[i] for row in wanted)]
        raise AssertionError('Состав Mihomo не соответствует правам')
    sing = [row for row in json.loads(body('singbox'))['outbounds'] if row.get('server')]
    facts['singbox'] = len(sing)
    facts['singbox_transports'] = sorted({row.get('transport', {}).get('type', 'tcp') for row in sing})
    actual = []
    for row in sing:
        tls = row.get('tls', {})
        transport = row.get('transport', {})
        if (row.get('uuid') or row.get('password')) not in credentials:
            raise AssertionError('В sing-box присутствуют чужие учётные данные')
        authority = transport.get('headers', {}).get('Host')
        if authority and authority not in (row['server'], [row['server']]):
            raise AssertionError('Неверный Host sing-box')
        actual.append((row['type'], row['server'], str(row['server_port']), tls.get('server_name', ''),
                       tls.get('utls', {}).get('fingerprint', ''), 'reality' if tls.get('reality', {}).get('enabled') else 'tls',
                       'hysteria' if row['type'] == 'hysteria2' else transport.get('type', 'tcp'),
                       transport.get('path', ''), transport.get('service_name', '')))
    supported = [row for row in wanted if row[6] != 'xhttp']
    if sorted(actual) != supported:
        facts['singbox_mismatch'] = [i for i in range(9) if sorted(row[i] for row in actual) != sorted(row[i] for row in supported)]
        raise AssertionError('Состав sing-box не соответствует правам')
    directory = str(Path(topology.SECRETS_MOUNT) / folder.relative_to(host.payload_dir))
    for scope in ('representations', 'share-links'):
        result = host.podman.exec(host.engine_client_name, ['python3', topology.SUBSCRIPTION_PROBE_SCRIPT,
            '--scope', scope, '--payload-dir', directory, '--ca', f'{topology.CA_MOUNT}/{topology.ISSUED_ROOT_NAME}'],
            check=False, timeout=300)
        facts[scope] = result.returncode
        if result.returncode:
            raise AssertionError('Не выполнена загрузка проверяемых профилей')
        loaded = json.loads(result.stdout)
        if scope == 'representations':
            facts['checks'] = [loaded['mihomo']['exit'], loaded['singbox']['check_exit'], loaded['xray_json']['wrapped']]
            facts['clash_exit'] = loaded['clash']['exit']
            if any(item.get('private_keys') for item in loaded.values()):
                raise AssertionError('В профиле обнаружено поле закрытого ключа')
            if any(facts['checks']) or loaded['mihomo']['duplicate_names'] or (trojan and facts['clash_exit']):
                raise AssertionError('Не загружены исходные профили')
        else:
            facts['imported'] = {field: loaded[field] for field in (
                'link_count', 'hosts', 'snis', 'ports', 'protocols', 'networks', 'fingerprints',
                'json_body_links', 'cross_representation_matches', 'cross_representation_issued', 'xray_outbounds')}
            if loaded['json_body_links'] or not loaded['credential_present'] or any(
                    loaded[field] != len(wanted) for field in ('cross_representation_matches',
                    'cross_representation_issued', 'xray_outbounds', 'link_count')):
                raise AssertionError('Неверный результат импорта ссылок')
    return credentials


def send(host, folder, node, network, security, allowed, facts, engine='xray'):
    directory = str(Path(topology.SECRETS_MOUNT) / folder.relative_to(host.payload_dir))
    deadline = time.monotonic() + 40
    while True:
        result = host.podman.exec(host.engine_client_name, ['python3', topology.TRAFFIC_PROBE_SCRIPT,
            '--scope', 'transfer', '--payload-dir', directory, '--ca', f'{topology.CA_MOUNT}/{topology.ISSUED_ROOT_NAME}',
            '--destination', f'{host.plan.data_echo_ip}:{topology.ECHO_HTTP_PORT}', '--engine', engine,
            '--network', network, '--security', security, '--host', host.node_names(node)['dial'], '--expect-refusal'],
            check=False, timeout=120)
        if result.returncode:
            raise AssertionError('Клиент не выполнил попытку подключения')
        response = json.loads(result.stdout)
        token = response['request_id']
        rows = (host.echo_dir / 'requests.jsonl').read_bytes().splitlines()
        matches = sum(json.loads(line)['request_id'] == token for line in rows)
        facts.update(request_id=token, delivered=response['delivered'], matches=matches, lines=len(rows))
        if not allowed:
            if not token or response['delivered'] or matches or response['outbounds'] != 1:
                raise AssertionError('Сохранённый профиль сохранил запрещённый доступ')
            return
        if response['delivered'] or time.monotonic() >= deadline:
            break
        time.sleep(2)
    if not response['delivered'] or not response['body_match'] or not response['request_id_match'] or response['status'] != 200:
        raise AssertionError('Нет передачи через разрешённый выход')
    receipt(rows, token, host.node_data_ip(node), response['sent_sha256'], response['sent_bytes'], facts)


def record_profiles(step, role, folder, wanted, measurement):
    files = {name: folder / (name + '.payload') for name, _, _ in panel_surface.REPRESENTATIONS}
    if any(sha256(path.read_bytes()).hexdigest() != measurement[name]['sha256'] for name, path in files.items()):
        raise AssertionError('Байты клиента изменились после импорта')
    measurement['profiles'] = {'phase': step, 'role': role, 'policy': 'ALLOW_ONLY',
                               'endpoints': [dict(zip(('protocol', 'address', 'port', 'sni', 'fingerprint',
                                                      'security', 'network', 'path', 'service'), row, strict=True))
                                             for row in wanted]}


def exercise(product, key, facts, consume=record_profiles, *, protocols=False):
    host = product.require_installed()
    nodes = ('panel', 'node') if key.startswith('node-one/') else (('panel',) if hasattr(host, 'remote') else ('',))
    names = [host.node_names(node) for node in nodes]
    remote = '/run/sub-' + uuid4().hex[:10]
    program = Path(__file__).with_name('rights_probe.py').read_bytes()
    host.engine_client()

    def operation(step):
        argv = ['python3', '-', step, remote, 'https://' + host.panel_domain,
                f'{topology.CA_MOUNT}/{topology.ACME_CA_BUNDLE_NAME}', *[row['reality'] for row in names]]
        if protocols:
            argv.insert(6, '--protocols')
        result = host.operator.run('cd /repo && PYTHONPATH=/harness ' + shlex.join(argv), payload=program, timeout=180)
        info = json.loads(result.stdout)
        facts[step] = info
        if result.returncode:
            raise AssertionError('Ошибка изменения прав пользователя')
        return info

    with TemporaryDirectory(dir=host.payload_dir) as directory:
        profiles = {}
        credentials = {}
        try:
            serving = key.endswith('/sub-served') or key.startswith('subscriptions/pack-')
            for step in (('create', 'split', 'restore') if serving else ('create', 'patch', 'revoke')):
                matrix = {role: sorted(row for node, name in zip(nodes, names, strict=True)
                                       for row in expected([name], role == 'control' or step in ('patch', 'revoke'),
                                                           host.node_protocol_pack if node == 'node' else product.protocol_pack))
                          for role in ('control', 'subject')}
                info = operation(step)
                for role, wanted in matrix.items():
                    folder = Path(directory) / (step + '-' + role)
                    folder.mkdir(mode=0o700)
                    profiles[step, role] = folder
                    formats = [name for name, _, _ in panel_surface.REPRESENTATIONS]
                    if protocols:
                        formats.extend(('json', 'json-old'))
                    for name in formats:
                        metadata = info[role][name]
                        result = host.operator.run(f'cat {remote}/{role}-{name}')
                        result.check_returncode()
                        if (metadata['type'] != aio.REPRESENTATION_MEDIA_TYPES.get(name, 'application/json')
                                or sha256(result.stdout).hexdigest() != metadata['sha256']):
                            raise AssertionError('Неверный тип или изменены байты подписки')
                        panel_surface.write_payload(folder / (name + '.payload'), result.stdout)
                    values = validate(host, folder, wanted, info[role].setdefault('import', {}))
                    if role == 'subject' and values & credentials[step, 'control']:
                        raise AssertionError('Пользователи получили общие учётные данные')
                    if role == 'control' and step != 'create' and values != credentials['create', role]:
                        raise AssertionError('Изменились учётные данные контрольного пользователя')
                    if role == 'subject' and step == 'revoke' and values & credentials['patch', role]:
                        raise AssertionError('Сохранились отозванные учётные данные')
                    credentials[step, role] = values
                    if serving and step != 'create':
                        original = profiles['create', role]
                        for name, _, _ in panel_surface.REPRESENTATIONS:
                            filename = name + '.payload'
                            from tools.podman_e2e.template_compat import same_body
                            if step == 'restore' or name == 'base64':
                                identical = same_body(name, (folder / filename).read_bytes(), (original / filename).read_bytes())
                                info[role][name]['original_document'] = identical
                                if not identical:
                                    raise AssertionError('Не восстановлено исходное представление')
                    consume(step, role, folder, wanted, info[role])
                if serving:
                    continue
                for node in nodes:
                    sample = info.setdefault('transfers', {}).setdefault(node or 'local', {})
                    for engine in ('xray', 'mihomo'):
                        attempts = sample.setdefault(engine, {})
                        send(host, profiles['create', 'control'], node, 'tcp', 'reality', True,
                             attempts.setdefault('control', {}), engine)
                        send(host, profiles[step, 'subject'], node, 'tcp', 'reality', True,
                             attempts.setdefault('fresh', {}), engine)
                        for transport in ('xhttp', 'hysteria'):
                            send(host, profiles['create', 'subject'], node, transport, 'tls', step == 'create',
                                 attempts.setdefault(transport, {}), engine)
                        if step != 'create':
                            saved = 'patch' if step == 'revoke' else 'create'
                            send(host, profiles[saved, 'subject'], node, 'tcp', 'reality', step == 'patch',
                                 attempts.setdefault('saved', {}), engine)
        finally:
            operation('cleanup')
