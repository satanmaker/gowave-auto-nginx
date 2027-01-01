"""Последовательное расширение All-in-One без смены установки и клиента."""
from hashlib import sha256
import json
from tempfile import TemporaryDirectory
from pathlib import Path

from tools.podman_e2e import fresh_install, matrix, multi_node, topology
from ..preparation import write_record
from .node_management import transfer
from .podman_pair import Pair


class Expansion(Pair, fresh_install.ComposedWizardTopology):
    """Сбор трафика только на уже подключённых нодах."""


def inventory(product, names):
    cluster = product.cluster_facts('node-management')
    if any(cluster[key]['status'] != 200 for key in ('nodes', 'hosts', 'profiles', 'squad')):
        raise AssertionError('Не получен полный состав объектов Панели')
    records = cluster['nodes']['records']
    if sorted(row['name'] for row in records) != sorted(names):
        raise AssertionError('Неожиданный состав нод')
    snapshot = {}
    for key in ('nodes', 'hosts', 'profiles'):
        rows = cluster[key]['records']
        by_id = {row['uuid']: row for row in rows}
        if not rows or len(rows) != len(by_id) or not all(by_id):
            raise AssertionError('Неоднозначные идентификаторы объектов Панели')
        snapshot[key] = by_id
    for node in records:
        profile = snapshot['profiles'][node['profile']]
        if not node['connected'] or not node['inbounds'] or set(node['inbounds']) != set(profile['inbounds']):
            raise AssertionError('Нода не подключена со всеми входами профиля')
        if not set(node['inbounds']) <= set(cluster['squad']['inbounds']):
            raise AssertionError('Группе недоступны входы ноды')
        for inbound in node['inbounds']:
            matches = [host for host in snapshot['hosts'].values() if host['inbound'] == inbound
                       and host['profile'] == node['profile'] and node['uuid'] in host['nodes'] and not host['disabled']]
            if len(matches) != 1:
                raise AssertionError('Вход не связан с единственным действующим Host')
    snapshot['nodes'] = {row['uuid']: {field: row[field] for field in ('name', 'address', 'port', 'profile', 'inbounds')}
                         for row in records}
    return snapshot


def expand(panel, key, facts):
    host = panel.require_installed()
    second = key == 'node-management/add-second'
    if not second:
        product = multi_node.MultiNodeProduct(host.podman, host.distribution, panel_pack=panel.protocol_pack,
                                              node_pack=host.node_protocol_pack)
        product.panel = panel
        product.topology = host
        panel.case_topology = matrix.MULTI_NODE
        host.management = product
    product = host.management
    names = ['local-node']
    exits = {'panel': host.target_name}
    if second:
        names.append(topology.NODE_NODE_NAME)
        exits['node'] = host.node_name
    facts['phase'] = 'snapshot'
    with TemporaryDirectory(dir=host.context.secret_dir) as directory:
        root = Path(directory)
        before = inventory(product, names)
        write_record(root / 'objects.json', before)
        saved = {}
        for path in host.payload_dir.glob('*.payload'):
            copy = root / path.name
            copy.touch(mode=0o600, exist_ok=False)
            data = path.read_bytes()
            copy.write_bytes(data)
            saved[path.name] = sha256(data).digest()
        if not saved:
            raise AssertionError('Не сохранены профили до изменения состава')
        facts['phase'] = 'registration'
        if second:
            name = multi_node.SECOND_NODE_NODE_NAME
            address = str(host.plan.second_node_ip)
            host.pin_secondary_trust(host.node2_name, address)
            outcome = host.node_add(name, observe=True, address=address, node_domain=host.node2_domain,
                                    reality_domain=host.node2_reality_domain, evidence_prefix='add-second')
        else:
            name = topology.NODE_NODE_NAME
            address = str(host.plan.node_ip)
            product.trust = host.pin_node_trust()
            outcome = host.node_add(observe=True, evidence_prefix='add-first')
            product.node_add_outcome = outcome
        facts['argv'] = host.dispatch_observation
        facts['exit'] = outcome.returncode
        if not outcome.ok:
            raise AssertionError('Панель не добавила ноду')
        role = 'node2' if second else 'node'
        host.ingress_roles.add(role)
        names.append(name)
        facts['phase'] = 'connected'
        facts['connected'] = product.wait_for_nodes(key, expected=len(names))['nodes']['connected_count']
        after = inventory(product, names)
        if not any(row['name'] == name and row['address'] == address and int(row['port']) == multi_node.NODE_PORT
                   for row in after['nodes'].values()):
            raise AssertionError('Адрес ноды не совпадает с зарегистрированным')
        for group, rows in json.loads((root / 'objects.json').read_bytes()).items():
            if any(after[group].get(uid) != row for uid, row in rows.items()):
                raise AssertionError('Изменились прежние объекты Панели')
        facts['preserved'] = {group: len(rows) for group, rows in before.items()}
        facts['phase'] = 'saved'
        for filename, digest in saved.items():
            if any(sha256((base / filename).read_bytes()).digest() != digest for base in (root, host.payload_dir)):
                raise AssertionError('Сохранённый профиль изменился до проверки')
        facts['saved'] = {node: transfer(panel, node, container) for node, container in exits.items()}
        exits[role] = host.node2_name if second else host.node_name
        facts['phase'] = 'renewed'
        fresh_install._refresh_subscriptions(panel, key)
        facts['renewed'] = {node: transfer(panel, node, container) for node, container in exits.items()}
        facts['phase'] = 'verified'
