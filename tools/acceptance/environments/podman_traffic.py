"""Сопоставление ответа Xray с отдельным журналом получателя рабочей пары."""
from hashlib import sha256
import json
import os
from uuid import uuid4

from tools.podman_e2e import matrix, multi_node, panel_surface, topology
from ..pilot import receipt, record_delivery
from ..preparation import write_record


def observe_transfer(host, facts):
    if 'remote_block' in facts:
        counters = host.podman.exec(host.node_name, ['iptables', '-nvxL', 'INPUT', '1'], check=False)
        hits = [int(fields[0]) for fields in map(str.split, counters.stdout.splitlines())
                if len(fields) > 3 and fields[2] == 'REJECT' and host.plan.engine_client_ip in fields
                and 'dpt:443' in fields]
        facts['remote_block']['packets'] = sum(hits)
    if not hasattr(host, 'transfer_result') or host.transfer_result.returncode:
        raise ValueError('Нет ответа процесса клиента')
    record_delivery(facts, json.loads(host.transfer_result.stdout),
                    (host.echo_dir / 'requests.jsonl').read_bytes().splitlines())


def remote_exit(product, path, cell, facts):
    host = product.require_node()
    key = 'pilot/remote-exit'
    panel = product.panel
    blocked = os.environ.get('GOWAVE_PILOT_BLOCK_REMOTE') == '1'
    if blocked:
        rule = ['INPUT', '-s', host.plan.engine_client_ip, '-p', 'tcp', '--dport', '443', '-j', 'REJECT']
        host.podman.exec(host.node_name, ['iptables', '-I', *rule])
        host.podman.exec(host.node_name, ['iptables', '-C', *rule])
        facts['remote_block'] = {'port': 443, 'source': 'client', 'verified': True}
    served = panel.collect_subscriptions(key)['representations']['xray-json']
    payload = (host.payload_dir / 'xray-json.payload').read_bytes()
    if (served['edge_status'] != 200 or not served['edge_identical'] or not payload
            or served['edge_bytes'] != len(payload) or served['sha256'] != sha256(payload).hexdigest()
            or served['secret_hits']):
        raise AssertionError('Выданная по HTTPS подписка не совпадает с файлом клиента')
    facts['subscription'] = {'user_agent': panel_surface.XRAY_USER_AGENT, 'status': served['edge_status'],
                             'bytes': len(payload), 'sha256': served['sha256']}
    direct = panel.traffic_facts(key, 'direct')
    if (direct['accepted'] or direct['recorded'] or direct['status'] != 403 or not direct['denied_recorded']
            or not direct['source_ip'] or direct['source_ip'] != direct['denied_source_ip']):
        raise AssertionError('Получатель не подтвердил запрет прямого обхода')
    facts['sources'] = sources = {'client': {'source_sha256': sha256(direct['source_ip'].encode()).hexdigest(), 'status': 403}}
    for role, name in (('panel', host.target_name), ('node', host.node_name)):
        token = uuid4().hex
        response = host.podman.exec(name, [
            'curl', '-q', '--noproxy', '*', '--max-time', '5', '--fail', '--silent',
            '-H', 'X-Request-Id: ' + token, '--data-binary', '@-',
            f'http://{host.plan.data_echo_ip}:{topology.ECHO_HTTP_PORT}/measure',
        ], input_text=token, timeout=10)
        reply = json.loads(response.stdout)
        digest = sha256(token.encode()).hexdigest()
        receipt((host.echo_dir / 'requests.jsonl').read_bytes().splitlines(), token, reply['source_ip'],
                digest, len(token), sources.setdefault(role, {}))
        if reply['request_id'] != token or reply['body_sha256'] != digest:
            raise AssertionError('Неверный ответ на предварительное измерение источника')
    if len({item['source_sha256'] for item in sources.values()}) != 3:
        raise ValueError('Выходы клиента и обеих нод неразличимы')
    write_record(path / 'before-transfer.json', facts)
    inbound = matrix.inbound(product.matrix, 'REALITY')
    try:
        result = multi_node.data_plane_case(product, inbound, 'xray', 'node')
    except Exception as error:
        facts['first_error'] = type(error).__name__
        write_record(path / 'transfer-failure.json', facts)
        try:
            observe_transfer(host, facts)
        except Exception as diagnostic:
            facts['observation_error'] = type(diagnostic).__name__
        raise
    observe_transfer(host, facts)
    facts['client'].update({field: result[field] for field in
                            ('engine_version', 'ingress_intended_matched', 'ingress_other_matched')})
    pin = next(item for item in product.context.prepared_tools['clients'] if item['id'] == 'xray')
    transport, security = result['transport'].split('/')
    return {'step_id': key, 'journey_id': key, 'state': 'pilot-pair', 'protocol_pack': product.node_pack,
            'node': result['node'], 'inbound': result['inbound'], 'client': result['client'],
            'transport': transport, 'security': security, 'path': 'direct', 'control': 'positive',
            'client_version': result['engine_version'], 'client_sha256': pin['sha256'],
            'installation_id': f"{cell['distribution']}/aio/install/{product.combination}", 'status': 'PASS'}
