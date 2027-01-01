"""Отказы до подключения к ноде на действующей установке из трёх серверов."""
from contextlib import ExitStack
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from tools.podman_e2e import fresh_install, multi_node, topology
from ..preparation import write_record
from .expansion import inventory
from .node_management import transfer


def state(host):
    result = host.operator.run(multi_node.duplicate_add_state_command())
    result.check_returncode()
    document = json.loads(result.stdout)
    if (document['journal_state'] != 'NODE_ADD_COMMITTED'
            or any(len(document[field]) != 64 for field in ('state_digest', 'journal_digest'))):
        raise ValueError('Не подтверждено чтение завершённого журнала и состояния')
    return document


def refuse_api(host, facts):
    rule = 'OUTPUT -d 127.0.0.1 -p tcp --dport 3000 -j REJECT'
    host.operator.run('iptables -I ' + rule).check_returncode()
    try:
        result = host.operator.run('cd /repo && source ./gowave-auto.sh && wizard_add_node_to_panel',
                                   terminal=True, timeout=60)
        text = (result.stdout + result.stderr).decode(errors='replace')
        facts['exit'] = result.returncode
        facts['api_refused'] = any(marker in text for marker in (
            'Panel API did not answer on the loopback', 'Panel API unavailable or invalid response',
            'CredentialError: check Panel domain, loopback'))
        if (not facts['api_refused'] or result.returncode in (0, 255)
                or any(marker in text.lower() for marker in ('node primary domain:', 'password:', 'fingerprint'))):
            raise AssertionError('Нет отказа до запроса доступа к ноде')
    finally:
        host.operator.run('iptables -D ' + rule).check_returncode()


def refuse(panel, key, facts):
    host = panel.require_installed()
    names = [multi_node.LOCAL_NODE_NAME, topology.NODE_NODE_NAME, multi_node.SECOND_NODE_NODE_NAME]
    exits = {'panel': host.target_name, 'node': host.node_name, 'node2': host.node2_name}
    duplicate = key == 'node-two/mn-dup-add'
    with TemporaryDirectory(dir=host.context.secret_dir) as directory:
        root = Path(directory)
        write_record(root / 'objects.json', inventory(host.management, names))
        write_record(root / 'state.json', state(host))
        saved = list(host.payload_dir.glob('*.payload'))
        if not saved:
            raise ValueError('Нет выданных профилей')
        for path in saved:
            copy = root / path.name
            copy.touch(mode=0o600, exist_ok=False)
            copy.write_bytes(path.read_bytes())
        with ExitStack() as cleanup:
            for remote in (host.remote, host.remote2):
                rule = f'INPUT -s {host.plan.target_ip} -p tcp --dport 22 -j REJECT'
                remote.run('iptables -I ' + rule).check_returncode()
                cleanup.callback(lambda target=remote: target.run('iptables -D ' + rule).check_returncode())
            if duplicate:
                outcome = host.node_add(topology.NODE_NODE_NAME, address=host.plan.second_node_ip,
                                        evidence_prefix='duplicate')
                facts['exit'] = outcome.returncode
                facts['named_existing'] = (multi_node.DUPLICATE_ADD_REFUSAL in outcome.stdout
                                           and host.plan.node_ip in outcome.stdout)
                if outcome.ok or not facts['named_existing'] or 'Traceback' in outcome.stdout:
                    raise AssertionError('Нет явного отказа из-за конфликта имени')
            else:
                refuse_api(host, facts)
            for remote in (host.remote, host.remote2):
                result = remote.run('iptables -nvxL INPUT 1')
                result.check_returncode()
                row = result.stdout.splitlines()[-1].split()
                if host.plan.target_ip.encode() not in row or b'dpt:22' not in row or int(row[0]):
                    raise AssertionError('Не подтверждено отсутствие подключения SSH к ноде')
                facts.setdefault('ssh_packets', {})[remote.role] = int(row[0])
        if (state(host) != json.loads((root / 'state.json').read_bytes())
                or inventory(host.management, names) != json.loads((root / 'objects.json').read_bytes())
                or any(path.read_bytes() != (root / path.name).read_bytes() for path in saved)):
            raise AssertionError('После отказа изменились состояние, журнал, объекты или подписка')
        facts['unchanged'] = True
        facts['saved'] = {node: transfer(panel, node, container) for node, container in exits.items()}
        fresh_install._refresh_subscriptions(panel, key)
        facts['renewed'] = {node: transfer(panel, node, container) for node, container in exits.items()}
        if duplicate:
            outcome = host.node_add(observe=True, evidence_prefix='same-name-and-address')
            facts['retry_exit'] = outcome.returncode
            facts['argv'] = host.dispatch_observation
            if not outcome.ok:
                raise AssertionError('Отказ при повторении прежнего имени и адреса')
            host.management.wait_for_nodes(key, expected=3)
            if inventory(host.management, names) != json.loads((root / 'objects.json').read_bytes()):
                raise AssertionError('Повторная регистрация изменила прежние объекты')
            facts['retry_saved'] = {node: transfer(panel, node, container) for node, container in exits.items()}
            fresh_install._refresh_subscriptions(panel, key)
            facts['retry_renewed'] = {node: transfer(panel, node, container) for node, container in exits.items()}
