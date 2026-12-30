"""Общие условия пилота: регистрация пары и подтверждение выхода получателем."""
from hashlib import sha256
import json


def registration(evidence, nodes, hosts, squad, access):
    control = evidence['core_hole_control']
    connected = evidence['panel_node_connected']
    if len(nodes['nodes']) != 2 or not all(connected.get(name) is True for name in nodes['nodes']):
        raise AssertionError('Панель не подтверждает подключение обеих нод')
    if evidence['unauthenticated_nodes_status'] != 401:
        raise AssertionError('Без авторизации ожидался HTTP 401')
    return {'access': access, 'connected': connected,
            'exit': evidence['node_add_returncode'], 'profiles': nodes['profile_count'],
            'inbounds_per_node': nodes['inbounds_per_node'], 'hosts_per_node': hosts['hosts_per_node'],
            'grants': squad['unique_granted_inbound_count'],
            'release_api_exit': evidence['core_host_block']['request_returncode'],
            'control_api_exit': control['core_host_block']['request_returncode'],
            'version_expected': evidence['node_core_version_expected'],
            'hosts': evidence['panel_hosts']['count'], 'anonymous': evidence['unauthenticated_nodes_status'],
            'version_binary': evidence['node_core_version_from_binary'],
            'version_status': evidence['node_core_version_from_status'],
            'unpinned_exit': control['control_returncode'], 'unpinned_core': control['control_core_path'],
            'blocked_api_lines': len(control['control_matched_lines'])}


def receipt(lines, request_id, source, digest, length, observation):
    records = [row for row in map(json.loads, lines) if row.get('request_id') == request_id]
    observation.update(request_id=request_id, lines=len(lines), matches=len(records), records=[{
        'body_sha256': row.get('body_sha256'), 'bytes': row.get('body_length'),
        'source_sha256': sha256(row.get('source_ip', '').encode()).hexdigest(),
        'denied': bool(row.get('denied')), 'method': row.get('method'),
    } for row in records])
    if not request_id or not source or not digest or not length or len(records) != 1:
        raise AssertionError('Нет единственной записи получателя с идентификатором запроса')
    row = records[0]
    if (row.get('method') != 'POST' or row.get('source_ip') != source or row.get('body_sha256') != digest
            or row.get('body_length') != length or row.get('denied')):
        raise AssertionError('Журнал получателя не подтверждает источник или тело запроса')
    observation.update(observation.pop('records')[0])


def record_delivery(facts, reply, lines):
    facts['client'] = {name: reply.get(name) for name in ('request_id', 'sent_sha256', 'sent_bytes', 'status',
                       'delivered', 'request_id_match', 'body_match', 'outbounds', 'network', 'security', 'engine')}
    block = facts.get('remote_block')
    if block:
        block['outcome'] = 'UNCONFIRMED'
    received = facts['receiver'] = {}
    try:
        receipt(lines, reply['request_id'], reply['source_ip'], reply['sent_sha256'], reply['sent_bytes'], received)
    except AssertionError:
        if (block and block.get('packets', 0) > 0 and reply['request_id'] and not received['matches']
                and reply['delivered'] is False and reply['status'] in (None, 502, 503, 504)
                and (reply['engine'], reply['network'], reply['security'], reply['outbounds'])
                == ('xray', 'tcp', 'reality', 1)):
            block['outcome'] = 'REFUSED'
            return
        raise
    finally:
        if block and reply.get('request_id') and any(
                row.get('method') == 'POST' and not row.get('denied')
                for row in received.get('records', [received])):
            block['outcome'] = 'BYPASS'
    if received['source_sha256'] != facts['sources']['node']['source_sha256']:
        raise AssertionError('Выход отличается от измеренного на удалённой ноде')
    if block:
        raise AssertionError('Удалённая передача прошла при блокировке пути')
