"""Измерения клиентов в пределах одной установки и одного пресета."""
from hashlib import sha256
import json
from pathlib import Path
from uuid import uuid4

import yaml

from tools.podman_e2e import topology
from ..pilot import receipt
from . import expansion, protocol_identity, rights


DOMAIN = 'api.ip.sb'


def _safe_log_line(line):
    import re
    cleaned = re.sub(r"[A-Za-z0-9+/=_.:-]{14,}", "<x>", line)
    cleaned = re.sub(r"\d+", "<n>", cleaned)
    return cleaned[:200]


def _node_journal(operator):
    markers = ('api.ip.sb', 'hysteria', 'quic', 'dial', 'failed', 'error', 'timeout', 'refused',
               'lookup', 'resolve', 'dns', 'eof', 'stream', 'panic', 'invalid', 'blocked', 'udp')
    try:
        probe = operator.run('journalctl -q -u gowave-node -u xray -n 150 --no-pager -o cat 2>&1', timeout=15)
    except Exception as error:
        return {'error': type(error).__name__}
    lines = probe.stdout.decode(errors='replace').splitlines()
    lowered = [line.lower() for line in lines]
    notable = [line for line, low in zip(lines, lowered)
               if any(marker in low for marker in ('error', 'fail', 'warn', 'eof', 'panic', 'refused',
                                                   'timeout', 'invalid', 'dial'))]
    return {'exit': probe.returncode, 'lines': len(lines),
            'counts': {marker: sum(marker in line for line in lowered) for marker in markers},
            'notable': [_safe_log_line(line) for line in notable[-6:]],
            'tail': [_safe_log_line(line) for line in lines[-6:]]}


def controls(host, nodes, facts):
    address = host.plan.data_echo_ip
    host.add_dns_records({name: {'A': [address]} for name in (DOMAIN, 'receiver.gstatic.com')})
    host.podman.exec_bash(host.engine_client_name, f'printf "\\n{address} {DOMAIN} receiver.gstatic.com\\n" >> /etc/hosts')
    resolved = host.podman.exec(host.engine_client_name, ['getent', 'ahostsv4', DOMAIN])
    if {line.split()[0] for line in resolved.stdout.splitlines()} != {address}:
        raise ValueError('Клиент не разрешил имя в адрес получателя')
    observed = {}
    for node in nodes:
        operator = host.remote if node == 'node' else host.operator
        token = uuid4().hex
        probe = operator.run(f'set -eu; printf "\\n{address} {DOMAIN} receiver.gstatic.com\\n" >> /etc/hosts; '
                             f'getent ahostsv4 {DOMAIN} receiver.gstatic.com; curl -fsS --noproxy "*" -H "X-Request-Id: {token}" '
                             f'--data {token} http://{address}:{topology.ECHO_HTTP_PORT}/measure >/dev/null')
        probe.check_returncode()
        if {line.split()[0].decode() for line in probe.stdout.splitlines()} != {address}:
            raise ValueError('Имя получателя не изолировано')
        expected = host.node_data_ip(node)
        try:
            receipt((host.echo_dir / 'requests.jsonl').read_bytes().splitlines(), token, expected,
                    sha256(token.encode()).hexdigest(), len(token), facts.setdefault(node or 'local', {}))
        except AssertionError as error:
            raise ValueError('Контрольный запрос не подтверждён получателем') from error
        udp = operator.run("python3 -c 'import json,socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); "
                           f's.settimeout(5); s.sendto(b"{token}", ("{address}", {topology.ECHO_UDP_PROBE_PORT})); '
                           "print(s.recv(4096).decode())'")
        udp.check_returncode()
        reply = json.loads(udp.stdout)
        if reply.get('marker') != token or reply.get('source_ip') != expected:
            raise ValueError('Не подтверждён контроль UDP')
        facts[node or 'local']['udp'] = reply['sha256']
        observed[node] = expected
    if len(set(observed.values())) != len(nodes):
        raise ValueError('Выходы неразличимы')
    return observed


def execute_variant(product, cell, facts):
    host = product.require_installed()
    pair = bool(cell.get('node_pack'))
    if pair:
        expansion.expand(product, 'node-management/add-first', facts.setdefault('registration', {}))
    nodes = ('panel', 'node') if pair else ('',)
    clients = protocol_identity.verify(product, facts.setdefault('identity', {}), cell['inputs']['matrix.yaml'],
                                       facts['controller'])
    sources = controls(host, nodes, facts.setdefault('controls', {}))
    server_sources = {}
    for node in nodes:
        for name in host.node_names(node).values():
            if not name:
                continue
            if name in server_sources and server_sources[name] != sources[node]:
                raise AssertionError('Имя сервера указывает на разные стороны')
            server_sources[name] = sources[node]
    used = set()
    results = facts['exchanges'] = []

    def consume(step, role, folder, wanted, info):
        rights.record_profiles(step, role, folder, wanted, info)
        if step == 'restore':
            return
        facts['client_phase'] = [step, role]
        yaml_doc = yaml.safe_load((folder / 'mihomo.payload').read_bytes())
        rules = yaml_doc['rules']
        target = next((rule.split(',')[2] for rule in rules if rule.startswith(('RULE-SET,apps_ipcheck,', 'DOMAIN,api.ip.sb,'))), '')
        mapping = {'api.ip.sb': target, 'proxy-groups': yaml_doc['proxy-groups'], 'rules': rules}
        group_file = folder / 'groups.json'
        group_file.touch(mode=0o600)
        group_file.write_text(json.dumps(mapping))
        directory = Path(topology.SECRETS_MOUNT) / folder.relative_to(host.payload_dir)
        program = str(Path(topology.TRAFFIC_PROBE_SCRIPT).with_name('protocol_client.py'))
        result = host.podman.exec(host.engine_client_name, ['python3', program, str(directory),
            f'{topology.CA_MOUNT}/{topology.ISSUED_ROOT_NAME}', f'{DOMAIN}:{topology.ECHO_HTTP_PORT}',
            f'{DOMAIN if step == "split" else host.plan.data_echo_ip}:{topology.ECHO_UDP_PROBE_PORT}',
            step, 'no' if pair else 'yes'], check=False, timeout=1200)
        if result.returncode:
            facts['client_exit'] = result.returncode
            if result.stdout.startswith('{'):
                facts['client_failure'] = json.loads(result.stdout)
                diagnostic = facts['client_failure'].get('diagnostic', {})
                samples = [*diagnostic.get('attempts', []), *diagnostic.get('history', [])]
                samples.extend(diagnostic[key] for key in ('transfer', 'controller') if key in diagnostic)
                if samples:
                    events = [json.loads(line) for line in (host.echo_dir / 'requests.jsonl').read_bytes().splitlines()]
                    violations = []
                    for sample in samples:
                        token = sample.get('request_id')
                        seen = [event for event in events if token and event.get('request_id') == token]
                        expected = server_sources.get(sample.get('server'))
                        sample['receiver_lines'] = len(events)
                        sample['receiver_matches'] = len(seen)
                        sample['reused'] = bool(token and token in used)
                        sample['expected_source'] = (all(event.get('source_ip') == expected for event in seen)
                                                     if seen and expected is not None else None)
                        sample['denied'] = any(event.get('denied') for event in seen)
                        sample['intact'] = (all(event.get('body_sha256') == event.get('expect_sha256')
                                                and event.get('expect_sha256') for event in seen)
                                            if seen else None)
                        sample['source_matches'] = (
                            sample['source_sha256'] == sha256(expected.encode()).hexdigest()
                            if sample.get('source_sha256') and expected is not None else None)
                        if sample['reused'] or sample['receiver_matches'] > 1:
                            violations.append('Повтор метки при отказе')
                        if sample.get('expected_source') is False or sample.get('source_matches') is False:
                            violations.append('Источник при отказе не совпал со стороной')
                        if sample['denied']:
                            violations.append('Получатель отказал запросу при отказе')
                        if sample.get('intact') is False:
                            violations.append('Тело контрольного запроса повреждено')
                    diagnostic['violations'] = violations
                    diagnostic['udp_listeners'] = {}
                    for node in nodes:
                        operator = host.remote if node == 'node' else host.operator
                        try:
                            probe = operator.run("ss -H -ulnp 'sport = :443'", timeout=10)
                            diagnostic['udp_listeners'][node or 'local'] = {
                                'exit': probe.returncode, 'listeners': len(probe.stdout.splitlines()),
                                'core': b'rw-core' in probe.stdout}
                        except Exception as error:
                            diagnostic['udp_listeners'][node or 'local'] = {'error': type(error).__name__}
                    if violations:
                        raise AssertionError(violations[0])
                    diagnostic['node_resolution'] = {}
                    diagnostic['node_journal'] = {}
                    for node in nodes:
                        operator = host.remote if node == 'node' else host.operator
                        expected = host.plan.data_echo_ip
                        name = node or 'local'
                        try:
                            lookup = operator.run(f'getent ahostsv4 {DOMAIN}', timeout=10)
                            addresses = {line.split()[0] for line in lookup.stdout.splitlines() if line.split()}
                            probe = operator.run(
                                f'curl -sS -m 8 -o /dev/null -w "%{{http_code}}" '
                                f'http://{DOMAIN}:{topology.ECHO_HTTP_PORT}/measure', timeout=15)
                            diagnostic['node_resolution'][name] = {
                                'exit': lookup.returncode, 'addresses': len(addresses),
                                'expected': addresses == {expected.encode()},
                                'curl_exit': probe.returncode,
                                'curl_status': probe.stdout.decode(errors='replace').strip()[:3]}
                        except Exception as error:
                            diagnostic['node_resolution'][name] = {'error': type(error).__name__}
                        diagnostic['node_journal'][name] = _node_journal(operator)
                if facts['client_failure'].get('error') == 'AssertionError':
                    raise AssertionError('Клиент нарушил условия выбора профиля')
                raise ValueError('Клиент не завершил обмен')
            facts['client_failure'] = [marker for marker in ('ImportError', 'ModuleNotFoundError', 'SyntaxError',
                'NameError', 'PermissionError', 'FileNotFoundError') if marker in result.stderr]
            raise ValueError('Клиент не завершил обмен')
        lines = (host.echo_dir / 'requests.jsonl').read_bytes().splitlines()
        expected = set()
        for protocol, address, _, _, _, security, network, _, _ in wanted:
            formats = [('xray', 'xray-json'), ('mihomo', 'mihomo')]
            if protocol != 'hysteria2':
                formats += [('xray', 'json'), ('xray-old', 'json'), ('xray-old', 'xray-json'), ('xray-old', 'json-old')]
            if step == 'create':
                formats.append(('xray', 'base64'))
            expected.update((binary, form, address, network, security) for binary, form in formats)
        for row in json.loads(result.stdout)['rows']:
            label = row['label']
            binary = row['binary']
            key = (binary, row['format'], label['server'], label['network'], label['security'])
            if key not in expected or clients[binary]['sha256'] != row['binary_sha256']:
                raise AssertionError('Подмена или повтор сочетания')
            expected.remove(key)
            node, = [name for name in nodes if label['server'] in host.node_names(name).values()]
            source = sources[node]
            sample = {'step': step, 'user': role, 'node': node or 'local', 'engine': binary,
                      'format': row['format'], 'network': label['network'], 'security': label['security']}
            results.append(sample)
            sample['control'] = row['control']
            for attempt in row['control']:
                token = attempt['request_id']
                seen = [entry for entry in map(json.loads, lines) if entry.get('request_id') == token]
                attempt.update(receiver_matches=len(seen), reused=token in used,
                               expected_source=all(entry['source_ip'] == source for entry in seen) if seen else None,
                               denied=any(entry.get('denied') for entry in seen),
                               intact=all(entry.get('body_sha256') == entry.get('expect_sha256')
                                          and entry.get('expect_sha256') for entry in seen) if seen else None)
                if token in used or len(seen) > 1:
                    raise AssertionError('Повтор метки готовности у получателя')
                if attempt['delivered'] and len(seen) != 1:
                    raise ValueError('Готовность получателя не подтверждена')
                if any(entry.get('source_ip') != source or entry.get('denied')
                       or entry.get('body_sha256') != entry.get('expect_sha256')
                       or not entry.get('expect_sha256') for entry in seen):
                    raise AssertionError('Контрольный запрос вышел с другой стороны')
                used.add(token)
            if not row['control'] or not row['control'][-1]['delivered']:
                raise ValueError('Недостаточно данных о готовности')
            sizes = (524288, 2097152, 16777216) if (not pair and binary == 'xray' and
                     row['format'] == 'xray-json' and label['network'] == 'grpc') else ()
            if len(row.get('bulk', [])) != len(sizes):
                raise AssertionError('Неполный набор двусторонних передач')
            if binary == 'mihomo':
                sample['readiness'] = row['readiness']
            for index, reply in enumerate([row['tcp'], *row.get('bulk', [])]):
                token = reply['request_id']
                if token in used or not reply['delivered'] or not reply['body_match'] or not reply['request_id_match']:
                    raise AssertionError('Нет уникального ответа TCP')
                used.add(token)
                receipt(lines, token, source, reply['sent_sha256'], reply['sent_bytes'],
                        sample.setdefault('tcp' if not index else 'bulk' + str(index), {}))
                if index:
                    event, = [entry for entry in map(json.loads, lines) if entry.get('request_id') == token]
                    size = sizes[index - 1]
                    if (reply['sent_bytes'] != size or reply['received_bytes'] != size
                            or event['echo_length'] != size or reply['download_bytes'] != size
                            or event['echo_sha256'] != reply['download_sha256']):
                        raise AssertionError('Расхождение размеров или сумм двусторонней передачи')
                    sample['bulk' + str(index)].update(download_bytes=size, download_sha256=reply['download_sha256'])
            if row['format'] in ('mihomo', 'xray-json') and binary != 'xray-old':
                udp = row['udp']
                token = udp['request_id']
                hits = [event for event in map(json.loads, lines) if event.get('payload_sha256') == udp['sent_sha256']]
                sample['udp'] = {'request_id': token, 'matches': len(hits), 'delivered': udp['delivered'],
                                 'source_sha256': sha256(udp['source_ip'].encode()).hexdigest(),
                                 'payload_sha256': udp['sent_sha256']}
                if token in used or len(hits) > 1 or any(hit.get('denied') for hit in hits):
                    raise AssertionError('Повтор или отказ UDP у получателя')
                if not udp['delivered'] or not hits:
                    raise ValueError('Выход UDP не измерен')
                hit = hits[0]
                if hit['source_ip'] != source or udp['source_ip'] != source or hit['payload_text'] != token:
                    raise AssertionError('Выход UDP обошёл ожидаемый источник')
                used.add(token)
        if expected:
            raise ValueError('Нет всех обязательных сочетаний')

    key = 'node-one/sub-served' if pair else 'local-proven/sub-served'
    rights.exercise(product, key, facts.setdefault('subscriptions', {}), consume, protocols=True)
    required = [row for row in cell['required_combinations'] if row['step_id'] == cell['steps'][0]['step_id']]
    measurements = []
    for sample in results:
        fields = {field: sample[field] for field in ('node', 'network', 'security', 'engine', 'format', 'step', 'user')}
        fields.update(panel_vision=bool(host.vision_domain), node_vision=bool(getattr(host, 'node_vision_domain', None)),
                      protocol_pack=host.node_protocol_pack if sample['node'] == 'node' else host.protocol_pack)
        for exchange in ('tcp', 'udp'):
            if exchange not in sample:
                continue
            fields['exchange'] = exchange
            matches = [row for row in required if fields.items() <= row.items()]
            if len(matches) != 1:
                raise AssertionError('Повтор или незапланированное сочетание')
            required.remove(matches[0])
            measurements.append({**matches[0], 'status': 'PASS', 'request_id': sample[exchange]['request_id']})
    if required:
        raise ValueError('Не выполнены все обязательства матрицы')
    return measurements
