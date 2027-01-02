"""Установка на независимых чистых целях и наблюдения до регистрации нод."""
from hashlib import sha256
import json
import os
from pathlib import Path
import signal
import tarfile
from tempfile import TemporaryDirectory
from uuid import uuid4

from tools.podman_e2e import aio, matrix, panel_only, preparation, topology
from tools.podman_e2e.runner import RunContext
from tools.podman_e2e.runtime_distribution import prepare_product, prepare_support
from ..pilot import receipt
from ..preparation import write_record
from .podman import _cleanup, operator_access
from .podman_pair import Pair, PairEngine


class PanelPair(Pair):
    echo_allow_sources = topology.PanelOnlyTopology.echo_allow_sources
    install_script = topology.PanelOnlyTopology.install_script

    def __post_init__(self):
        super().__post_init__()
        self.node2_name = self.context.resource_name('node2')
        self.node3_name = self.context.resource_name('node3')

    def node_names(self, node=''):
        if node == 'node2':
            return {'dial': topology.NODE2_DOMAIN, 'reality': topology.NODE2_REALITY_DOMAIN,
                    'vision': topology.NODE2_VISION_DOMAIN}
        if node == 'node3':
            return {'dial': topology.NODE3_DOMAIN, 'reality': topology.NODE3_REALITY_DOMAIN,
                    'vision': topology.NODE3_VISION_DOMAIN}
        return super().node_names(node)

    def node_data_ip(self, node=''):
        if node == 'node2':
            return str(self.plan.data_second_node_ip)
        if node == 'node3':
            return str(self.plan.data_third_node_ip)
        return super().node_data_ip(node)

    def zone(self):
        data = super().zone()
        for domain, address in (
                (topology.NODE2_DOMAIN, self.plan.second_node_ip),
                (topology.NODE2_REALITY_DOMAIN, self.plan.second_node_ip),
                (topology.NODE2_VISION_DOMAIN, self.plan.second_node_ip),
                (topology.NODE3_DOMAIN, self.plan.third_node_ip),
                (topology.NODE3_REALITY_DOMAIN, self.plan.third_node_ip),
                (topology.NODE3_VISION_DOMAIN, self.plan.third_node_ip)):
            data['records'][domain] = {'A': [address]}
        return data

    def install(self):
        return self.dispatch(self.install_script(), topology.INSTALL_TIMEOUT_SECONDS, 'panel-only-install')


class SingleTarget(topology.AioTopology):
    dispatch = Pair.dispatch
    install = Pair.install

    def transfer_facts(self, *args, **kwargs):
        self.transfer_result = super().transfer_facts(*args, **kwargs)
        return self.transfer_result

    def create(self):
        super().create()
        self.podman.exec_bash(self.target_name, 'set -eu; rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub; '
                              'ssh-keygen -A; systemctl restart ssh.service')
        self.operator = operator_access(self.podman, 'panel', self.target_name, self.network,
                                        self.context.secret_dir, self.client_name)
        return self


class EmptyPanel(SingleTarget):
    install_script = topology.PanelOnlyTopology.install_script

    def install(self):
        return self.dispatch(self.install_script(), topology.INSTALL_TIMEOUT_SECONDS, 'panel-only-install')


def before_install(operator, archive, delivery):
    login = operator.login()
    if not login['authenticated']:
        raise ValueError('Нет входа контроллера')
    with tarfile.open(archive, 'r:gz') as package:
        manifest = package.extractfile('distribution.json').read()
    digest = sha256(manifest).hexdigest()
    if digest != delivery['runtime_manifest_sha256']:
        raise ValueError('Подменён манифест')
    files = json.loads(manifest)['files']
    checks = [f'{digest}  distribution.json', *(f"{item['sha256']}  {item['path']}" for item in files)]
    operator.run('set -eu; cd /repo; sha256sum --strict -c -',
                 payload=('\n'.join(checks) + '\n').encode()).check_returncode()
    return {**ssh_snapshot(operator, login), 'manifest_sha256': digest, 'verified_files': len(files)}


class ExistingInstallation(ValueError):
    pass


def require_clean(operator):
    result = operator.run('set -eu; for path in /opt/gowave /opt/gowave-node '
                          '/var/lib/gowave-auto-nginx/state.json /root/gowave-credentials.txt; do '
                          'if test -e "$path" || test -L "$path"; then exit 42; fi; done')
    if result.returncode == 42:
        raise ExistingInstallation('Цель уже использовалась для установки')
    result.check_returncode()


def ssh_snapshot(operator, login):
    if not login['authenticated']:
        raise ValueError('Нет входа контроллера')
    require_clean(operator)
    result = operator.run('set -eu; sha256sum /etc/ssh/sshd_config; /usr/sbin/sshd -T; echo ---; '
                          'printf "%s\\n" "${SSH_CONNECTION##* }"; cat /proc/net/tcp; '
                          'if test -r /proc/net/tcp6; then cat /proc/net/tcp6; fi')
    result.check_returncode()
    policy, listeners = result.stdout.decode().split('\n---\n')
    lines = policy.splitlines()
    effective = [line for line in lines[1:] if line.partition(' ')[0] in
                 ('port', 'permitrootlogin', 'passwordauthentication', 'pubkeyauthentication',
                  'kbdinteractiveauthentication', 'authenticationmethods')]
    connected, *rows = listeners.splitlines()
    listening = {int(fields[1].split(':')[1], 16) for fields in map(str.split, rows) if fields[3] == '0A'}
    configured = {int(line.split()[1]) for line in effective if line.startswith('port ')}
    ports = sorted(listening & (configured | {int(connected)}))
    if not configured or int(connected) not in ports:
        raise ValueError('Нет наблюдения SSH')
    return {'access': login, 'sshd_config_sha256': lines[0].split()[0], 'effective': effective,
            'ssh_ports': ports, 'connected_port': int(connected)}


def local_traffic(product, facts):
    host = product.require_installed()
    facts['phase'] = 'cover'
    import time
    facts['cover'] = {}
    started = time.monotonic()
    while True:
        listener = host.operator.run("ss -H -ltnp 'sport = :8443'", timeout=8)
        facts['listener_wait_seconds'] = round(time.monotonic() - started, 2)
        if not listener.returncode and b'rw-core' in listener.stdout:
            break
        if time.monotonic() - started >= 90:
            raise AssertionError('Нет входа REALITY перед проверкой сайта прикрытия')
        time.sleep(2)
    for route in aio.cover_routes():
        if route['sni'] not in (topology.COVER_DOMAIN, host.reality_domain):
            continue
        label = 'cover' if route['sni'] == topology.COVER_DOMAIN else 'reality'
        reports = aio.cover_route_facts(product, route)
        site = reports['site']
        probe = site.get('probe') or {}
        sample = facts['cover'][label] = {'exit': site['returncode'], 'status': probe.get('status'),
                                         'html': '<html' in str(probe.get('body_snippet')).lower(),
                                         'bytes': probe.get('body_length')}
        served = aio.require_cover_site_served('AIO-INSTALL', route, reports)
        sample['sha256'] = served['site_sha256']
    if facts['cover']['cover']['sha256'] != facts['cover']['reality']['sha256']:
        raise AssertionError('Разные сайты прикрытия')
    facts['phase'] = 'traffic'
    transfer = aio.case_data_plane(product, matrix.inbound(product.matrix, 'REALITY'), 'xray')
    reply = json.loads(host.transfer_result.stdout)
    received = {}
    receipt((host.echo_dir / 'requests.jsonl').read_bytes().splitlines(), reply['request_id'],
            str(host.plan.data_target_ip), reply['sent_sha256'], reply['sent_bytes'], received)
    return {'receiver': received,
            'client_version': transfer['engine_version'], 'ingress': transfer['ingress_intended_matched']}


def empty_host(product):
    shape = panel_only.case_host_shape(product)
    return {**{key: shape[key] for key in ('units', 'node_unit_files', 'udp_443_listeners',
            'ufw_udp_443_rules', 'traffic_listeners', 'traffic_processes', 'traffic_binaries',
            'credentials', 'public_cover_status')}, 'lineages': len(shape['certificate_lineages']),
            'ports': sorted({int(address.rsplit(':', 1)[1]) for address in shape['listeners']}),
            'nginx_test': 0, 'panel_status': shape['public_panel'].get('status')}


def empty_api(product):
    shape = panel_only.case_api_shape(product)
    return {'login_status': shape['login_status'], 'state': shape['state'],
            'short_uuid_length': shape['default_user']['short_uuid_length'],
            **{name: shape[name]['count'] for name in ('hosts', 'nodes', 'profiles', 'squads', 'tokens')}}


class WizardAccess:
    def __init__(self, host, facts):
        self.host = host
        self.before = facts['remote_before']
        self.results = facts['access_attempts'] = []
        self.pending = []

    def __call__(self, prompt):
        if prompt in ('retry-offer', 'skip-retry'):
            self.verify()
        if not prompt.endswith('-fingerprint'):
            return
        host = self.host
        if prompt in ('ssh-fingerprint', 'node1-fingerprint'):
            controller = host.remote
        elif prompt in ('node2-fingerprint', 'retry-fingerprint', 'refused-fingerprint'):
            controller = host.remote2
        else:
            raise ValueError('Неизвестная цель мастера настройки')
        unit = 'acceptance-' + uuid4().hex
        root = '/run/' + unit
        address = host.plan.node_ip if controller is host.remote else host.plan.second_node_ip
        self.pending.append((controller, unit, root, address))
        host.operator.run(f'set -eu; systemd-run --quiet --unit={unit} -p RuntimeDirectory={unit} '
                          f'-p RuntimeDirectoryMode=0700 -p RuntimeMaxSec=2700 ssh-agent -D -a {root}/agent; '
                          f'for i in {{1..50}}; do test -S {root}/agent && break; sleep .1; done; '
                          'set -- /tmp/gowave-wizard-ssh.*/id_ed25519; test "$#" = 1; '
                          f'SSH_AUTH_SOCK={root}/agent ssh-add -t 2600 "$1" </dev/null').check_returncode()
        keys = controller.known_hosts.read_text().splitlines()
        port = self.before[controller.role]['connected_port']
        endpoint = address if port == 22 else f'[{address}]:{port}'
        pinned = ''.join(f'{endpoint} {line.split(maxsplit=1)[1]}\n' for line in keys if not line.startswith('#'))
        host.operator.upload(root + '/hosts', pinned.encode()).check_returncode()

    def verify(self):
        for controller, unit, root, address in self.pending:
            result = self.host.operator.run(
                f'export LC_ALL=C SSH_AUTH_SOCK={root}/agent; ssh-add -l >/dev/null || exit 1; '
                'ssh -v -F /dev/null -o BatchMode=yes -o IdentityFile=none -o ConnectTimeout=5 '
                '-o StrictHostKeyChecking=yes -o GlobalKnownHostsFile=/dev/null '
                f'-o UserKnownHostsFile={root}/hosts -p {self.before[controller.role]["connected_port"]} root@{address} true')
            login = controller.login()
            denied = (result.returncode == 255 and b'Offering public key:' in result.stderr
                      and b'Permission denied' in result.stderr)
            self.results.append({'role': controller.role, 'exit': result.returncode, 'rejected': denied,
                                 'controller': login['authenticated']})
            if not denied or not login['authenticated']:
                raise AssertionError('Не подтверждён отзыв ключа мастера настройки при доступном контроллере')
        self.close()

    def close(self):
        if self.pending:
            units = ' '.join(unit for _, unit, _, _ in self.pending)
            self.host.operator.run('systemctl stop ' + units).check_returncode()
            self.pending.clear()


def observe(host, cell, archive, observed, fetch=None):
    steps = cell['steps']
    key = steps[0]['step_id']
    facts = observed[key]['facts']
    if key.startswith('protocols/'):
        from .protocol_identity import prepare_controller
        facts['phase'] = 'controller'
        facts['controller'] = prepare_controller()
    facts['phase'] = 'before-install'
    facts['before'] = before_install(host.operator, archive, cell['delivery'])
    facts['remote_before'] = {remote.role: ssh_snapshot(remote, remote.login())
                              for remote in (getattr(host, 'remote', None), getattr(host, 'remote2', None)) if remote}
    if key == 'installation/mn-env-contract':
        from tools.podman_e2e import fresh_install, multi_node
        case = multi_node.ENV_CONTRACT_CASE_ID
        facts['phase'] = 'install'
        product = multi_node.MultiNodeProduct(host.podman, cell['distribution'], panel_pack=1, node_pack=1)
        install = product.panel.install(host=host)
        product.topology = host
        facts['install_exit'] = install['install_returncode']
        product.trust = host.pin_node_trust()
        facts['phase'] = 'node-add-environment'
        name = 'node-env'
        address = str(host.plan.node_ip)
        script = multi_node.env_contract_add_script(name, address, host.node_domain, host.node_reality_domain)
        outcome = host.dispatch(script, topology.NODE_ADD_TIMEOUT_SECONDS, 'mn-env-contract')
        facts['exit'] = outcome.returncode
        if not outcome.ok:
            raise AssertionError('Отказ регистрации через переменные окружения')
        facts['phase'] = 'registration'
        product.wait_for_nodes(case, expected=2)
        surface = product.panel_surface(case)['surface']
        nodes = surface['nodes']
        state = fresh_install._state_document(host.podman, host, case)
        matches = [row for row in state['nodes'] if row['name'] == name]
        if (nodes['count'] != 2 or nodes['names'].count(name) != 1 or not nodes['connected'].get(name)
                or f'{address}:{multi_node.NODE_PORT}' not in nodes['endpoints'] or surface['hosts']['count'] < 2
                or len(matches) != 1 or not nodes['uuids'].get(name) or matches[0]['uuid'] != nodes['uuids'][name]
                or matches[0]['nodeDomain'] != host.node_domain or matches[0]['realityDomain'] != host.node_reality_domain):
            raise AssertionError('Состояние установки и Панели не подтверждает параметры ноды')
        facts.update(phase='registered', node_count=nodes['count'], hosts=surface['hosts']['count'],
                     connected=nodes['connected'][name], domains_match=True, uuid_matches=True, access=host.logins())
        observed[key]['status'] = 'PASS'
        return
    if key in ('installation/po-cascade-auto', 'installation/po-cascade-shared'):
        from tools.podman_e2e import cascade_e2e, distribution_cases, panel_only
        require_clean(host.operator)
        facts['phase'] = 'bootstrap'
        delivery = distribution_cases.deliver_candidate(host)
        facts['archive_sha256'] = delivery['archive_sha256']
        product = panel_only.PanelOnlyProduct(host.podman, cell['distribution'])
        product.host = host
        facts['phase'] = 'wizard'
        if key.endswith('po-cascade-auto'):
            result = cascade_e2e.case_po_cascade_auto(
                product, fresh_host=True, entrypoint=delivery['entrypoint'])
        else:
            result = cascade_e2e.case_po_cascade_shared(
                product, fresh_host=True, entrypoint=delivery['entrypoint'])
        for field, value in result.items():
            facts[field] = value
        facts['phase'] = 'installed'
        observed[key]['status'] = 'PASS'
        return
    if key.startswith('installation/'):
        from tools.podman_e2e import distribution_cases, fresh_install
        facts['phase'] = 'bootstrap'
        delivery = distribution_cases.deliver_candidate(host)
        facts['archive_sha256'] = delivery['archive_sha256']
        local = key == 'installation/aio-install-wizard'
        if local:
            product = aio.AioProduct(host.podman, cell['distribution'], install_case_id=fresh_install.AIO_CASE_ID,
                                     protocol_pack=cell['pack'])
        else:
            product = panel_only.PanelOnlyProduct(host.podman, cell['distribution'])
        product.host = host
        facts['phase'] = 'wizard'
        host.wizard_access = WizardAccess(host, facts)
        try:
            if local:
                evidence = fresh_install.wizard_aio(product, host, delivery, fetch)
            elif key == 'installation/mn-wizard-flow':
                evidence = fresh_install.wizard_flow(host.podman, host, delivery, cell['distribution'], None)
                for field in ('exit', 'previous_uuid_preserved', 'retry_only_failed_node', 'retry_succeeded',
                              'returned_to_menu', 'no_duplicate_nodes', 'partial_summary',
                              'duplicate_cover_question_repeated', 'earlier_questions_unchanged'):
                    facts[field] = evidence[field]
                facts['nodes'] = {name: len(evidence[name]) for name in
                                  ('uuids_before', 'uuids_after_partial', 'uuids_after_retry')}
                facts['uuid_snapshots'] = {stage: sorted(sha256(value.encode()).hexdigest()
                                                         for value in evidence[stage].values())
                                           for stage in facts['nodes']}
                evidence['transfers'] = []
                for field, transfers in evidence.items():
                    if '_traffic_' in field:
                        facts[field] = len(transfers)
                        evidence['transfers'].extend(transfers)
            elif key == 'installation/po-install-wizard':
                evidence = fresh_install.wizard_panel(host.podman, host, product, delivery)
            else:
                evidence = fresh_install.wizard_partial(host.context, host.podman, host, product, delivery,
                                                         cell['distribution'], None)
            host.wizard_access.verify()
            if not local and not facts['access_attempts']:
                raise AssertionError('Нет попыток входа временным ключом')
        except AssertionError as error:
            import re
            text = str(error.__context__ or error)
            facts['diagnostic'] = {
                'lines': len(text.splitlines()), 'kind': type(error.__context__ or error).__name__,
                'markers': [word for word in ('Permission denied', 'No such file', 'not found', 'failed',
                    'Failed to fetch', 'Could not resolve', 'not installed', 'Connection refused',
                    'already in use', 'not reachable', 'ERROR', 'ACME', 'certificate', 'country',
                    'Read-only file system', 'not permitted', 'preflight', 'Installing', 'nginx', 'systemd',
                    'exit code', 'Port ', 'DNS', 'already exists', 'domain', 'invalid', 'timeout') if word in text],
                'locations': re.findall(r'([a-zA-Z0-9_-]+\.sh): (?:line )?(\d+)', text)[-5:],
            }
            raise
        finally:
            facts['prompts'] = getattr(host, 'wizard_steps', [])
            host.wizard_access.close()
            if product.outcome is not None:
                facts['exit'] = product.outcome.returncode
        for field in ('login_status', 'node_count', 'traffic_listeners', 'temporary_access_revoked',
                      'partial_success_exit_code', 'failed_phase', 'successful_sibling_connected',
                      'no_secret_leak', 'summary'):
            if field in evidence:
                facts[field] = evidence[field]
        facts['transfers'] = [{k: row[k] for k in ('client', 'inbound', 'status')} for row in evidence['transfers']]
        if local:
            facts['units'] = aio.case_services(product)['units']
        facts['phase'] = 'installed'
        observed[key]['status'] = 'PASS'
        return
    conflict = key == 'panel/install' and os.environ.get('GOWAVE_ACCEPTANCE_PORT_CONFLICT') == '1'
    if conflict:
        host.operator.run('set -eu; systemd-run --unit=acceptance-port --socket-property=ListenStream=127.0.0.1:3000 '
                          '/bin/false; systemctl is-active --quiet acceptance-port.socket').check_returncode()
        facts['conflict'] = {'port': 3000, 'active_before': True}
    facts['phase'] = 'install'
    standalone = key.startswith(('subscriptions/pack-', 'protocols/'))
    if key == 'aio/install' or standalone:
        product = aio.AioProduct(host.podman, cell['distribution'], protocol_pack=cell['pack'])
    else:
        product = panel_only.PanelOnlyProduct(host.podman, cell['distribution'])
    try:
        if key == 'aio/install' or standalone:
            versions = product.install(host=host)
        else:
            product.host = host
            product.outcome = host.install()
            if not product.outcome.ok:
                raise AssertionError('Отказ установки Панели')
            versions = product.require_panel_version()
    finally:
        if product.outcome is not None:
            facts['exit'] = product.outcome.returncode
            if not product.outcome.ok:
                units = ('gowave', 'gowave-node', 'nginx', 'fail2ban')
                result = host.operator.run('systemctl is-active ' + ' '.join(units))
                states = result.stdout.decode().splitlines()
                if len(states) == len(units):
                    facts['units'] = dict(zip(units, states))
                text = product.outcome.stdout
                facts['terminal_lines'] = len(text.splitlines())
                facts['markers'] = [marker for marker in ('Port 3000 is in use', 'Failed to fetch',
                                    'Could not resolve', 'No space left', 'Conflicting listening ports detected')
                                    if marker in text]
                if conflict:
                    active = host.operator.run('systemctl is-active --quiet acceptance-port.socket')
                    facts['conflict']['active_after'] = active.returncode == 0
    facts['panel_version'] = versions['panel_version']
    facts['phase'] = 'services'
    if key == 'aio/install' or standalone:
        services = aio.case_services(product)
        facts['units'] = services['units']
        facts['ports'] = sorted({int(address.rsplit(':', 1)[1]) for address in services['listeners']})
        facts['phase'] = 'traffic'
        if fetch:
            fetch(host, product)
        facts.update(local_traffic(product, facts))
        if key.startswith('protocols/'):
            from .protocols import execute_variant
            facts['phase'] = 'protocols'
            observed[key]['measurements'] = execute_variant(product, cell, facts)
        elif standalone:
            from .rights import exercise
            facts['phase'] = 'subscriptions'
            exercise(product, key, facts.setdefault('subscriptions', {}))
    facts['phase'] = 'installed'
    observed[key]['status'] = 'PASS'
    for step in sorted(steps[1:], key=lambda row: row['step_id'].startswith(('node-management/', 'node-one/', 'node-two/'))):
        name = step['step_id']
        blocked = [dep for dep in step['depends_on'] if observed[dep]['status'] != 'PASS']
        if blocked:
            observed[name] = {'status': 'BLOCKED', 'reason': ', '.join(blocked)}
            continue
        sample = {}
        try:
            probe = {'empty-panel/po-host': empty_host, 'empty-panel/po-api': empty_api,
                     'local-proven/sub-edge': aio.case_subscription_edge,
                     'local-proven/sub-edge-bad': aio.case_subscription_edge_forgery}.get(name)
            if name == 'local/traffic':
                sample.update({field: facts[field] for field in ('receiver', 'client_version', 'ingress')})
            elif name in ('local-proven/aio-revoke', 'node-one/mn-revoke') or name.endswith('/sub-served'):
                from .rights import exercise
                exercise(product, name, sample)
            elif name.endswith('/sub-b64'):
                source = name.rsplit('/', 1)[0] + '/sub-served'
                sample['source'] = source
                for phase in ('create', 'split', 'restore'):
                    measurement = observed[source]['facts'][phase]
                    sample[phase] = {role: {'https': measurement[role]['base64'],
                                            'client': measurement[role]['import']}
                                     for role in ('subject', 'control')}
            elif name == 'local-proven/sub-compat':
                from .subscriptions import compatibility
                compatibility(product, sample)
            elif name.startswith('local-proven/sub-ua-'):
                policy = name.rsplit('-', 1)[1]
                report = aio.panel_probe(product, name, 'ua-' + policy)['policy']
                sample.update(report)
                if report['policy'] != policy or set(report['comparisons']) != set(aio.REPRESENTATIONS):
                    raise AssertionError('Проверены не все представления подписки')
                for comparison in report['comparisons'].values():
                    if (comparison['refusal_status'] != 403 or comparison['refusal_contains_subscription']
                            or not comparison['standard_foreign_identical'] or not comparison['reference_sources_checked']
                            or comparison['standard_status'] != 200 or comparison['foreign_status'] != 200):
                        raise AssertionError('Нарушена политика User-Agent')
            elif probe:
                sample.update(probe(product))
            else:
                from .node_management import manage
                manage(product, name, sample)
            observed[name] = {'status': 'PASS', 'facts': sample}
        except Exception as error:
            observed[name] = failure(error, sample)
            if hasattr(error, 'signum'):
                raise


def failure(error, facts):
    from tools.podman_e2e.terminal_driver import TerminalDriverError
    if isinstance(error, TerminalDriverError):
        import re
        text = str(error)
        code = re.search(r'; exit=(-?\d+);', text)
        facts['terminal_exit'] = int(code[1]) if code else None
        facts['terminal_markers'] = [marker for marker in (
            'No space left', 'Failed to fetch', 'Could not resolve', 'not found', 'Permission denied',
            'error:', 'Error:', 'curl:', 'HTTP 403', 'HTTP 502', 'HTTP 503', 'timed out', 'timeout',
            'xray', 'nginx', 'apt-get', 'dpkg', 'certificate', 'ACME', 'local-node-name', 'fingerprint',
            'unreachable', 'skip this node', 'routing', 'pack', 'address', 'Country for the check',
            'DNS', 'resolve', 'TLS', '443', 'already in use', 'renewal', 'failed running', 'GitHub',
            'Could not', 'download', 'checksum', 'signature', '404', '429', '502', '503', 'unexpected',
            'Failed to', 'No route', 'Connection', 'reset', 'temporary failure', 'denied') if marker in text]
    chain = [error]
    while chain[-1].__context__ is not None and not chain[-1].__suppress_context__:
        previous = chain[-1].__context__
        if previous in chain:
            break
        chain.append(previous)
    if len(chain) > 1:
        facts['secondary_errors'] = [type(item).__name__ for item in reversed(chain[:-1])]
        error = chain[-1]
    trace = error.__traceback__
    facts['failure_path'] = []
    while trace:
        code = trace.tb_frame.f_code
        facts['failure_path'].append(f'{Path(code.co_filename).name}:{code.co_name}:{trace.tb_lineno}')
        trace = trace.tb_next
    return {'status': 'FAIL' if isinstance(error, AssertionError) else 'INCOMPLETE',
            'reason': type(error).__name__, 'facts': facts}


def podman_target(path, cell, archive, observed, state):
    panel = cell['steps'][0]['input_state'] == 'clean-panel'
    with TemporaryDirectory(prefix='gowave-install-') as scratch:
        root = Path(scratch)
        composed = cell['steps'][0]['step_id'] == 'installation/mn-wizard-flow'
        environment_add = cell['steps'][0]['step_id'] == 'installation/mn-env-contract'
        expansion = cell.get('node_pack') or any(step['step_id'] == 'node-management/add-first' for step in cell['steps'])
        mode = 'multi-node' if composed or environment_add or expansion else 'panel-only' if panel else 'aio'
        context = RunContext(mode, path / 'target', 6300,
                             run_id=state['owner'], keep=True, secret_dir=root, distribution=cell['distribution'],
                             selection_mode='selected', filters=cell['only'], campaign_id=cell['campaign_id'])
        engine = PairEngine(context)
        context.install_signal_handlers()
        try:
            context.product_root = root / 'product'
            context.harness_root = root / 'harness'
            context.environment['product'] = prepare_product(archive.resolve(), context.product_root,
                                                              delivery=root / 'runtime-delivery')
            prepare_support(Path(__file__).resolve().parents[3], context.harness_root)
            preparation.prepare_cell(context, engine)
            cls = EmptyPanel if panel else SingleTarget
            if panel and any('remote-node-1' in step['roles'] for step in cell['steps']):
                cls = PanelPair
            if environment_add or expansion:
                from .expansion import Expansion
                pair = Expansion if expansion else Pair
                pack, remote = cell['pack'], cell.get('node_pack') or 1
                host = pair(engine, distribution=cell['distribution'],
                            vision_domain=topology.VISION_DOMAIN if matrix.pack_includes_vision(pack) else None,
                            node_vision_domain=topology.NODE_VISION_DOMAIN if matrix.pack_includes_vision(remote) else None,
                            protocol_pack=pack, node_protocol_pack=remote).create()
                if expansion and any('remote-node-2' in step['roles'] for step in cell['steps']):
                    host.start_second_node()
                    host.remote2 = operator_access(engine, 'remote-node-2', host.node2_name, host.network,
                                                   context.secret_dir, host.client_name)
            elif composed:
                from tools.podman_e2e.fresh_install import ComposedWizardTopology
                host = ComposedWizardTopology(engine, distribution=cell['distribution']).create()
                host.start_second_node()
                host.remote = operator_access(engine, 'remote-node-1', host.node_name, host.network,
                                              context.secret_dir, host.client_name)
                host.remote2 = operator_access(engine, 'remote-node-2', host.node2_name, host.network,
                                               context.secret_dir, host.client_name)
                host.operator = operator_access(engine, 'panel', host.target_name, host.network,
                                                context.secret_dir, host.client_name)
            else:
                pack = cell.get('pack', 1)
                host = cls(engine, distribution=cell['distribution'],
                           vision_domain=topology.VISION_DOMAIN if matrix.pack_includes_vision(pack) else None,
                           protocol_pack=pack)
                host.create()
            if cell['steps'][0]['step_id'] == 'installation/mn-partial-success':
                from tools.podman_e2e import target_image
                name = context.resource_name('node-refused')
                domains = (topology.NODE2_DOMAIN, topology.NODE2_REALITY_DOMAIN)
                host.start_secondary_node(name, host.plan.second_node_ip, domains)
                target_image.assert_clean(engine, name)
                host.add_dns_records({domain: {'A': [host.plan.second_node_ip]} for domain in domains})
                host.remote2 = operator_access(engine, 'remote-node-2', name, host.network,
                                               context.secret_dir, host.client_name)
            observe(host, cell, archive, observed)
        finally:
            for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
                signal.signal(sig, signal.SIG_IGN)
            try:
                state['cleanup'] = _cleanup(engine, state)
            finally:
                context.restore_signal_handlers()


def qemu_target(path, cell, archive, observed, state):
    import subprocess
    from .qemu import preflight
    from .qemu_pair import Transport, deliver, deliver_ingress_probe, fetch_subscription

    key = cell['steps'][0]['step_id']
    cell['single_target'] = not any('remote-node-1' in step['roles'] for step in cell['steps'])
    cell['verified_archive'] = archive
    cell['installations'] = [item for item in cell['installations'] if item['step_id'] == key]

    def journey(host, operators, facts):
        host.operator = operators['panel']
        host.remote = operators.get('remote-node-1')
        if 'remote-node-2' in operators:
            host.remote2 = operators['remote-node-2']
            if key == 'installation/mn-partial-success':
                host.node2_name = host.context.resource_name('node-refused')
        if 'remote-node-3' in operators:
            host.remote3 = operators['remote-node-3']
        host.fetch_subscription = fetch_subscription
        host.qemu_state = facts
        host.operators = operators
        host.podman = Transport(host)
        context = host.context
        context.artifact_dir = path / 'target'
        context.artifact_dir.mkdir(mode=0o700)
        preparation.prepare_cell(context, host.podman)
        if key != 'panel/install' or not cell['single_target']:
            host.engine_client()
        if key.startswith('installation/') and key != 'installation/mn-env-contract':
            root = host.operator.identity.parent
            context.product_root = root / 'product'
            context.environment['product'] = prepare_product(archive.resolve(), context.product_root,
                                                              delivery=root / 'runtime-delivery')
        digest = deliver(host, archive, operators=operators.values())
        if digest != cell['delivery']['runtime_archive_sha256']:
            raise ValueError('Архив не совпадает с планом')
        facts['delivery_sha256'] = digest
        support = host.operator.identity.parent / 'support'
        prepare_support(Path(__file__).resolve().parents[3], support)
        payload = subprocess.check_output(['tar', '-czf', '-', '-C', support, 'tools'])
        host.operator.run('set -eu; cd /repo; test ! -e tools; tar -xzf -; ln -s /repo /harness',
                          payload=payload).check_returncode()
        facts['ingress_probe_sha256'] = deliver_ingress_probe(support, operators)
        try:
            observe(host, cell, archive, observed, fetch_subscription)
        except Exception as error:
            observed[key] = failure(error, observed[key]['facts'])
            if hasattr(host, 'terminal_failure'):
                observed[key]['facts']['terminal'] = host.terminal_failure
            raise

    report = preflight(cell, state['owner'], journey)
    state.update(report)
    if not report['missing'] and not report['facts'].get('resource_observations'):
        report['missing'][key] = 'Не завершён сбор показаний QEMU'
    if report['missing']:
        if observed[key]['status'] != 'FAIL':
            observed[key].update(status='INCOMPLETE', reason=report['missing'].get(key, 'Нет наблюдения'))
        for step in cell['steps'][1:]:
            observed.setdefault(step['step_id'], {'status': 'BLOCKED', 'reason': key})


def execute(path, cell, archive):
    observed = {}
    states = {}
    wizard = 'installation/aio-install-wizard'
    target = qemu_target if cell['environment'] == 'qemu' else podman_target
    for key in (s['step_id'] for s in cell['steps'] if not s['depends_on']):
        steps = []
        selected = {key}
        for step in cell['steps']:
            if step['step_id'] == key or (step['depends_on'] and selected.issuperset(step['depends_on'])):
                steps.append(step)
                selected.add(step['step_id'])
        packs = {}
        default_pack = int(key.rsplit('-', 1)[1]) if key.startswith('subscriptions/pack-') else 1
        node_pack = None
        if key.startswith('protocols/'):
            local, _, remote = key.split('/')[1].partition('-')
            default_pack = int(local)
            node_pack = int(remote) if remote else None
        for pack in matrix.PROTOCOL_PACKS if key == wizard else (default_pack,):
            tag = f'pack-{pack}' if key == wizard else key
            stage = path / tag.replace('/', '-')
            stage.mkdir(mode=0o700)
            state = states[tag] = {'owner': 'install-' + uuid4().hex, 'cleanup': 'INCOMPLETE'}
            facts = {'owner': state['owner'], 'phase': 'preparation'}
            result = {key: {'status': 'INCOMPLETE', 'facts': facts}}
            try:
                target(stage, {**cell, 'steps': steps, 'pack': pack, 'node_pack': node_pack}, archive, result, state)
            except Exception as error:
                result[key] = failure(error, facts)
                for child in steps[1:]:
                    result.setdefault(child['step_id'], {'status': 'BLOCKED', 'reason': key})
                if hasattr(error, 'signum'):
                    state['signal'] = error.signum
            if key == wizard:
                packs[tag] = result[key]
                observed[key] = {'status': result[key]['status'], 'facts': packs}
            else:
                observed.update(result)
            write_record(path / 'installation-state.json', states)
            write_record(path / 'installation-steps.json', observed)
            stop = state['cleanup'] != 'PASS' or state.get('signal') or state.get('facts', {}).get('signal')
            if stop or result[key]['status'] != 'PASS':
                break
        if stop:
            break
    if cell['environment'] == 'qemu':
        samples = [row for state in states.values() for row in state.get('facts', {}).get('resource_observations', [])]
        write_record(path / 'pair-state.json', {'facts': {'resource_observations': samples},
                                               'missing': {k: v['reason'] for k, v in observed.items()
                                                           if v['status'] != 'PASS' and 'reason' in v}})
    return observed, 'PASS' if all(s['cleanup'] == 'PASS' for s in states.values()) else 'TEARDOWN_FAILED'
