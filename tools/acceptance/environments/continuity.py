"""Выходы прежнего клиента во время остановки и удаления первой ноды."""
from pathlib import Path
from tempfile import TemporaryDirectory

from tools.podman_e2e import fresh_install, multi_node, topology
from ..preparation import write_record
from .expansion import inventory
from .node_management import transfer


def continuity(panel, key, facts):
    host = panel.require_installed()
    product = host.management
    names = [multi_node.LOCAL_NODE_NAME, multi_node.SECOND_NODE_NODE_NAME, topology.NODE_NODE_NAME]
    exits = {'panel': host.target_name, 'node2': host.node2_name, 'node': host.node_name}
    removing = key == 'node-two/remove-and-return'
    with TemporaryDirectory(dir=host.context.secret_dir) as directory:
        root = Path(directory)
        before = inventory(product, names)
        write_record(root / 'objects.json', before)
        paths = list(host.payload_dir.glob('*.payload'))
        if not paths:
            raise ValueError('Не найдены исходные профили')
        for path in paths:
            copy = root / path.name
            copy.touch(mode=0o600, exist_ok=False)
            copy.write_bytes(path.read_bytes())
        facts['baseline'] = {node: transfer(panel, node, container) for node, container in exits.items()}
        facts['phase'] = 'stop'
        try:
            stop = product.node_service('stop', key)
            if stop['returncode'] or stop['state'] != 'inactive':
                raise AssertionError('Нет подтверждения остановки ноды')
            product.wait_for_node_connection(key, False, multi_node.OUTAGE_TIMEOUT_SECONDS)
            if removing:
                facts['phase'] = 'remove'
                uid, = [uid for uid, row in before['nodes'].items() if row['name'] == topology.NODE_NODE_NAME]
                owned = [ident for ident, row in before['hosts'].items() if row['nodes'] == [uid]]
                if not owned or len(owned) != len(before['nodes'][uid]['inbounds']):
                    raise AssertionError('Не подтверждён набор Host только удаляемой ноды')
                command = ('from modules.api_client import GoWaveClient\n'
                           'client = GoWaveClient.management("/var/lib/gowave-auto-nginx/state.json")\n'
                           f'node, = [n for n in client.list_nodes() if n["name"] == {topology.NODE_NODE_NAME!r}]\n'
                           'from tools.podman_e2e.panel_surface import identifier\n'
                           f'if identifier(node["uuid"]) != {uid!r}: raise SystemExit(2)\n'
                           'targets = []\n'
                           'for row in client.list_hosts():\n'
                           '    refs = [n["uuid"] if isinstance(n, dict) else n for n in row.get("nodes") or []]\n'
                           '    if refs == [node["uuid"]]: targets.append(row["uuid"])\n'
                           f'if sorted(map(identifier, targets)) != {sorted(owned)!r}: raise SystemExit(3)\n'
                           'for ident in targets: client.delete_host(ident)\n'
                           'client.delete_node(node["uuid"])\n')
                result = host.operator.run('cd /repo && PYTHONPATH=/harness python3 -', payload=command.encode())
                facts['delete_exit'] = result.returncode
                result.check_returncode()
                remaining = product.cluster_facts(key)['nodes']
                if remaining['status'] != 200 or sorted(row['name'] for row in remaining['records']) != sorted(names[:-1]):
                    raise AssertionError('Панель не подтвердила удаление ровно одной ноды')
            facts['phase'] = 'degraded'
            if any(path.read_bytes() != (root / path.name).read_bytes() for path in paths):
                raise AssertionError('Клиент получил другую подписку до проверки прежних выходов')
            refused = panel.transfer_facts(key, 'REALITY', 'xray', node='node', expect_refusal=True)
            facts['unavailable'] = refused.get('delivered') is False
            facts['control'] = {}
            for node in ('panel', 'node2'):
                facts['control'][node] = transfer(panel, node, exits[node])
            if not facts['unavailable']:
                raise AssertionError('Остановленная нода продолжает передавать данные')
            panel._subscriptions = None
            panel._subscription_error = ''
            if hasattr(host, 'fetch_subscription'):
                host.fetch_subscription(host, panel)
            panel.subscription_payloads(key)
            facts['renewed_control'] = {node: transfer(panel, node, exits[node]) for node in ('panel', 'node2')}
            if not removing:
                renewed = panel.transfer_facts(key, 'REALITY', 'xray', node='node', expect_refusal=True)
                facts['renewed_unavailable'] = renewed.get('delivered') is False
                if not facts['renewed_unavailable']:
                    raise AssertionError('Новый профиль провёл трафик через остановленную ноду')
        finally:
            if removing and facts.get('delete_exit') == 0:
                outcome = host.node_add(observe=True, evidence_prefix='return-first')
                facts['argv'] = host.dispatch_observation
                facts['return_exit'] = outcome.returncode
                if not outcome.ok:
                    raise AssertionError('Не выполнена повторная регистрация')
            else:
                start = product.node_service('start', key)
                if start['returncode']:
                    raise AssertionError('Нода не запущена после остановки')
        facts['phase'] = 'reconnected'
        product.wait_for_nodes(key, expected=3)
        after = inventory(product, names)
        if any(len(after[group]) != len(rows) for group, rows in before.items()):
            raise AssertionError('После возврата изменилось количество объектов')
        for path in paths:
            path.write_bytes((root / path.name).read_bytes())
        facts['saved'] = {node: transfer(panel, node, container) for node, container in exits.items()}
        fresh_install._refresh_subscriptions(panel, key)
        facts['renewed'] = {node: transfer(panel, node, container) for node, container in exits.items()}
        facts['phase'] = 'verified'
