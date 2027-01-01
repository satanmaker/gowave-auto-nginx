"""Переходы управления на той же установке, где проверены исходные условия."""
import json

from tools.podman_e2e import aio, fresh_install, matrix, panel_only
from ..pilot import receipt


def transfer(product, node, container):
    host = product.require_installed()
    core = fresh_install._read_core(host.podman, container, 'node-management')
    result = fresh_install._reality_transfer(product, 'xray', node, core)
    reply = json.loads(host.transfer_result.stdout)
    received = {}
    receipt((host.echo_dir / 'requests.jsonl').read_bytes().splitlines(), reply['request_id'],
            host.node_data_ip(node), reply['sent_sha256'], reply['sent_bytes'], received)
    return {'receiver': received, 'status': result['status'], 'client': result['client'], 'core': core}


def squad(product, facts):
    proof = product.squad_facts('PO-SQUAD')
    surface = aio.panel_probe(product, 'PO-SQUAD', 'surface')['surface']
    hosts, squads = surface['hosts'], surface['squads']
    facts.update(hosts=hosts['count'], inbounds=squads['mvp_inbound_count'],
                 nodes=proof['panel_node_count'], squads=proof['squad_count'],
                 allowed=proof['hosts_naming_state_squad'], modes=proof['host_squad_modes'])
    if (any(proof[key] != 200 for key in ('nodes_status', 'hosts_status', 'squads_status'))
            or hosts['status'] != 200 or squads['status'] != 200 or not squads['mvp_inbound_digest']
            or hosts['inbound_digest'] != squads['mvp_inbound_digest']
            or not hosts['count'] == squads['mvp_inbound_count'] == proof['hosts_naming_state_squad'] > 0
            or proof['host_squad_modes'] != ['ALLOW_ONLY'] or not proof['mvp_squad_present']
            or not proof['panel_node_count'] == proof['nodes_in_state'] == proof['squad_count'] == 1):
        raise AssertionError('Host и права первой ноды не соответствуют входам группы')


def manage(product, key, facts):
    host = product.require_installed()
    if key == 'panel/first':
        facts['phase'] = 'registration'
        panel_only.case_squad(product)
        facts['exit'] = product.node_add_outcome.returncode
        facts['phase'] = 'subscription'
        product.case_topology = matrix.MULTI_NODE
        fresh_install._refresh_subscriptions(product, 'PO-SQUAD')
        facts['phase'] = 'transfer'
        facts['transfer'] = transfer(product, 'node', host.node_name)
    elif key == 'panel-one/po-squad':
        squad(product, facts)
    elif key == 'panel-one/po-squad-refused':
        attempt = panel_only.case_refused_payload(product)
        facts.update({name: value for name, value in attempt.items() if isinstance(value, (int, bool))})
        if product.squad_facts('PO-SQUAD-REFUSED')['host_count'] != attempt['hosts_before']:
            raise AssertionError('После удаления контрольных записей изменилось количество Host')
    else:
        raise ValueError('Неизвестный переход управления')
