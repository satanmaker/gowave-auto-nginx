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
    if not hasattr(host, 'qemu_state'):
        return transition(product, key, facts)
    from .qemu import measure_phase
    from .qemu_pair import reboot_pair
    state, operators = host.qemu_state, host.operators
    with measure_phase(state, operators, key, key):
        transition(product, key, facts)
    if key not in ('panel/first', 'node-management/add-first'):
        return
    pair = {role: operators[role] for role in ('panel', 'remote-node-1')}
    exits = {'node': host.node_name}
    if key == 'node-management/add-first':
        exits['panel'] = host.target_name
    with measure_phase(state, pair, 'reboot', key):
        reboot_pair(pair, state, facts.setdefault('reboot', {}))
        import time
        started = time.monotonic()
        samples = facts['recovery'] = []
        while time.monotonic() - started < 90:
            sample = {'seconds': round(time.monotonic() - started, 2)}
            samples.append(sample)
            for node in exits:
                operator = pair['panel' if node == 'panel' else 'remote-node-1']
                listener = operator.run("ss -H -ltnp 'sport = :8443'", timeout=8)
                sample[node] = listener.returncode == 0 and b'rw-core' in listener.stdout
                edge = operator.run("ss -H -ltnp 'sport = :443'", timeout=8)
                sample[node + '_nginx'] = edge.returncode == 0 and b'nginx' in edge.stdout
                route = operator.run(f'ip -j route get {host.plan.data_echo_ip}', timeout=8)
                sample[node + '_route'] = (route.returncode == 0 and
                                           json.loads(route.stdout)[0].get('prefsrc') == host.node_data_ip(node))
            if all(sample[node + suffix] for node in exits for suffix in ('', '_nginx', '_route')):
                surface = aio.panel_probe(product, key, 'surface')['surface']
                sample['connected'] = surface['nodes']['connected_count']
                if sample['connected'] == len(exits):
                    break
            time.sleep(2)
        else:
            raise AssertionError('После перезагрузки не восстановились входы и связь с Панелью')
    for phase in ('saved-after-reboot', 'renewed-after-reboot'):
        with measure_phase(state, pair, phase, key):
            if phase == 'renewed-after-reboot':
                fresh_install._refresh_subscriptions(product, key)
            facts[phase] = {}
            for node, container in exits.items():
                try:
                    facts[phase][node] = transfer(product, node, container)
                except AssertionError:
                    reply = json.loads(host.transfer_result.stdout)
                    facts['delivery_failure'] = {'node': node, 'phase': phase, 'delivered': reply.get('delivered'),
                                                 'status': reply.get('status'), 'markers': [marker for marker in (
                                                     'timeout', 'refused', 'reset', 'EOF', 'dial', 'TLS', 'DNS')
                                                     if marker in str(reply.get('reason', ''))]}
                    raise
            if key == 'panel/first':
                squad(product, facts.setdefault('permissions-after-reboot', {}))
            else:
                from .expansion import inventory
                from tools.podman_e2e import topology
                inventory(host.management, ['local-node', topology.NODE_NODE_NAME])


def add_cascade_node(product, key, facts):
    """Регистрирует вторую или третью удалённую ноду на том же Panel-only хосте."""
    from tools.podman_e2e import cascade_e2e, topology
    host = product.require_installed()
    second = key == 'panel/second'
    container = host.node2_name if second else host.node3_name
    address = str(host.plan.second_node_ip if second else host.plan.third_node_ip)
    data_address = str(host.plan.data_second_node_ip if second else host.plan.data_third_node_ip)
    domains = ([topology.NODE2_DOMAIN, topology.NODE2_REALITY_DOMAIN, topology.NODE2_VISION_DOMAIN]
               if second else [topology.NODE3_DOMAIN, topology.NODE3_REALITY_DOMAIN, topology.NODE3_VISION_DOMAIN])
    facts['phase'] = 'host'
    if getattr(host, 'qemu_state', None) is None:
        host.start_cascade_node(container, address, data_address, domains)
    else:
        # В QEMU все четыре гостя уже подняты; остаётся привязать ключ Панели и хост-ключ.
        host.pin_secondary_trust(container, address)
    facts['address'] = address
    facts['name'] = f'node-{2 if second else 3}'
    facts['phase'] = 'registration'
    outcome = host.node_add(
        facts['name'], address=address, node_domain=domains[0], reality_domain=domains[1],
        vision_domain=domains[2], protocol_pack=4, observe=False,
        evidence_prefix=('panel-node2-add' if second else 'panel-node3-add'))
    facts['exit'] = outcome.returncode
    if not outcome.ok:
        raise AssertionError(f"Панель не добавила {facts['name']}: {outcome.tail(2000)}")
    facts['phase'] = 'connected'
    state = cascade_e2e._panel_state(product)
    matches = [row for row in state.get('nodes') or []
               if isinstance(row, dict) and row.get('name') == facts['name']]
    if len(matches) != 1 or str(matches[0].get('address')) != address:
        raise AssertionError('Состояние Панели не подтверждает ноду')
    import time
    deadline = time.monotonic() + 120
    confirmed = None
    while time.monotonic() < deadline:
        status, body = cascade_e2e._panel_api(product, 'GET', '/api/nodes')
        items = ((body.get('response') or {}).get('nodes') if isinstance(body.get('response'), dict)
                 else body.get('response'))
        rows = [row for row in (items or []) if isinstance(row, dict) and row.get('name') == facts['name']]
        # Panel 1.5.1 не публикует isXrayRunning; живого rw-core проверяем на самой ноде.
        if (status == 200 and len(rows) == 1 and rows[0].get('isConnected') is True
                and rows[0].get('isXrayRunning', True) is not False):
            probe = host.podman.exec_bash(
                container, 'systemctl is-active --quiet gowave-node && ss -Hlnpt | grep -F rw-core',
                check=False, timeout=30)
            if probe.returncode == 0:
                confirmed = rows[0]
                break
        time.sleep(2)
    if confirmed is None:
        raise AssertionError('API Панели и нода не подтверждают подключённый Xray')
    facts['nodes'] = len(state.get('nodes') or [])
    facts['connected'] = sum(1 for row in state.get('nodes') or []
                             if isinstance(row, dict) and row.get('connected'))
    facts['xray_uptime'] = confirmed.get('xrayUptime')
    facts['phase'] = 'verified'


def transition(product, key, facts):
    host = product.require_installed()
    if key in ('node-management/add-first', 'panel/first'):
        from .installation import ExistingInstallation, require_clean
        try:
            require_clean(host.operator)
        except ExistingInstallation:
            facts['reuse_refused'] = True
        else:
            raise AssertionError('Установленная Панель принята за чистую цель')
        note = host.operator.run('stat -c "%u:%a:%F" /root/gowave-credentials.txt')
        note.check_returncode()
        if note.stdout.strip() != b'0:600:regular file':
            raise AssertionError('Памятка администратора должна принадлежать root и иметь права 0600')
        login = aio.panel_probe(product, key, 'surface')['login']
        facts['admin'] = {'uid': 0, 'mode': '0600', 'status': login['status'], 'authenticated': login['token_present']}
        if login['status'] != 200 or not login['token_present']:
            raise AssertionError('Не подтверждён вход по памятке администратора')
    if key in ('panel/second', 'panel/third'):
        add_cascade_node(product, key, facts)
    elif key in ('node-management/add-first', 'node-management/add-second'):
        from .expansion import expand
        expand(product, key, facts)
    elif key in ('node-two/outage', 'node-two/remove-and-return'):
        from .continuity import continuity
        continuity(product, key, facts)
    elif key == 'node-two/mn-sshkey':
        from .ssh_rotation import rotate
        rotate(host.management, facts)
    elif key in ('node-two/mn-dup-add', 'node-two/mn-add-node-refused'):
        from .refusals import refuse
        refuse(product, key, facts)
    elif key.startswith('node-two/mtls-'):
        from tools.podman_e2e import multi_node
        cluster = host.management
        checks = (multi_node.case_mtls_verifier, multi_node.case_mtls_http_classification,
                  multi_node.case_mtls_panel_auth, multi_node.case_mtls_untrusted_client,
                  multi_node.case_mtls_absent_client, multi_node.case_mtls_mismatched_pair,
                  multi_node.case_mtls_untrusted_ca, multi_node.case_mtls_wrong_sni)
        index = int(key[-2:])
        positive = cluster.mtls_positive()
        facts.update(verifier_exit=positive['returncode'], payload_first=positive['payload_verified_before_socket'],
                     tls13=positive['handshake_pass'], response=positive['response'])
        if index == 2 or index > 3:
            multi_node.case_mtls_verifier(cluster)
            negative = cluster.mtls_negatives()
            if negative['returncode'] or 'control' not in negative['report']:
                raise ValueError('Не получен отчёт отрицательных проверок mTLS')
            control = negative['report']['control']
            if control['outcome'] != 'HTTP_RESPONSE' or control['version'] != 'TLSv1.3':
                raise ValueError('Не получен контрольный ответ через TLS 1.3')
            facts['control_http'] = int(control['status_line'].split()[1])
            if facts['control_http'] != 401:
                raise AssertionError('Без JWT нода не подтвердила отказ HTTP 401')
        if index == 8:
            from .edge_route import observe
            observe(host, facts.setdefault('edge', {}))
            listener = host.remote.run("ss -H -ltnp 'sport = :3002 or sport = :443'")
            listener.check_returncode()
            rows = listener.stdout.splitlines()
            facts['route'] = {'service_direct': any(b':3002 ' in row and b'gowave-node' in row for row in rows),
                              'edge_nginx': any(b':443 ' in row and b'nginx' in row for row in rows)}
            if not all(facts['route'].values()):
                raise ValueError('Не подтверждены владельцы служебного и публичного портов')
        evidence = checks[index - 1](cluster)
        for field, value in evidence.items():
            if isinstance(value, (bool, int)):
                facts[field] = value
            elif isinstance(value, dict) and 'outcome' in value:
                facts[field] = {k: value[k] for k in ('outcome', 'version', 'error') if k in value}
    elif key == 'empty-panel/mn-add-node-refused':
        from .refusals import refuse_api
        before = aio.panel_probe(product, key, 'cluster')['cluster']
        refuse_api(host, facts)
        if before != aio.panel_probe(product, key, 'cluster')['cluster']:
            raise AssertionError('После отказа изменились объекты пустой Панели')
        facts['unchanged'] = True
    elif key == 'empty-panel/po-unreachable':
        from .unreachable import skip
        skip(product, facts)
    elif key.startswith(('panel-pair/po-cascade-', 'panel-three/po-cascade-')):
        from .cascades import transition as cascade_transition
        cascade_transition(product, key, facts)
    elif key == 'panel/first':
        facts['phase'] = 'registration'
        host.observe_registration = True
        try:
            panel_only.case_squad(product)
        finally:
            host.observe_registration = False
        facts['argv'] = host.dispatch_observation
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
