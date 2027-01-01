"""Предварительный осмотр одноразовых целей без установки продукта."""
import json
from pathlib import Path
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
from uuid import uuid4

from .operator import Operator
from .podman_network import measure_sources, start_client
from tools.podman_e2e import target_image
from tools.podman_e2e.podman import Podman, PodmanUnavailable, require_rootful
from tools.podman_e2e.runner import RunContext


_SERVICES = ('gowave', 'xray', 'nginx')


def _inspect(engine: Podman, name: str) -> dict:
    facts = target_image.assert_clean(engine, name)
    facts['distribution'] = engine.exec_bash(
        name, 'set -eu; source /etc/os-release; printf "%s-%s" "$ID" "$VERSION_ID"'
    ).stdout.strip()
    facts['kernel'] = engine.exec(name, ['uname', '-r']).stdout.strip()
    # Не только запущенные службы: отдельно ищем выключенные и загруженные в память.
    for query in ('list-unit-files', 'list-units'):
        units = engine.exec(name, ['systemctl', query, '--type=service', '--all', '--no-legend', '--no-pager',
                                   '--plain', '--full'])
        names = [line.split()[0] for line in units.stdout.splitlines() if line.strip()]
        if 'ssh.service' not in names:
            raise target_image.TargetImageError(f'{name}: неполный ответ systemctl {query}')
        facts[query] = [unit for unit in names if unit.startswith(_SERVICES)]
    return facts


def _clients(step: dict) -> set[str]:
    clients = {item['client'] for item in step['matrix'] if item.get('client')}
    if step['step_id'] in ('local/traffic', 'pilot/remote-exit'):
        clients.add('xray')
    return clients


def operator_access(engine, role, name, network, root, controller):
    address = engine.address(name, network)
    identity = root / (role + '-operator')
    known_hosts = root / (role + '-hosts')
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(identity)],
                   stdin=subprocess.DEVNULL, check=True, timeout=15)
    host_key = engine.exec(name, ['cat', '/etc/ssh/ssh_host_ed25519_key.pub']).stdout.split()
    if len(host_key) < 2 or host_key[0] != 'ssh-ed25519':
        raise ValueError('Не подтверждён ключ хоста')
    known_hosts.write_text(' '.join([address, *host_key[:2]]) + '\n')
    public = identity.with_suffix('.pub').read_text()
    engine.exec_bash(name, 'set -eu; umask 077; mkdir -p /root/.ssh; set -C; cat > /root/.ssh/authorized_keys',
                     input_text=public)
    # Внутренняя сеть недоступна с хоста. Берём только сеть отдельного
    # контроллера: ключ и процесс ssh остаются за пределами всех целей.
    pid = int(engine._run(['inspect', '--format', '{{.State.Pid}}', controller]).stdout)
    if pid <= 1:
        raise ValueError('Не запущен контроллер')
    return Operator(role, address, identity, known_hosts, transport=('nsenter', '-t', str(pid), '-n', '--'))


def _access_control(engine, role, name, network, controller, cell):
    with TemporaryDirectory(dir=engine.context.secret_dir) as scratch:
        operator = operator_access(engine, role, name, network, Path(scratch), controller)
        keys = '/root/.ssh/authorized_keys'
        held = keys + '.held'
        try:
            observation = operator.observe_access(
                lambda: engine.exec(name, ['mv', keys, held]),
                lambda: engine.exec(name, ['mv', held, keys]))
            if observation['status'] == 'PASS':
                if any('product-cli' in step['capabilities'] for step in cell['steps']):
                    observation['cli'] = operator.inspect_cli(cell['verified_archive'], cell['delivery'])
                sample = uuid4().hex.encode()
                path = '/root/.ssh/transfer-' + uuid4().hex
                sent = operator.upload(path, sample)
                received = operator.run(f'cat {path} && rm -- {path}')
                observation['transfer'] = sent.returncode == received.returncode == 0 and received.stdout == sample
                if not observation['transfer']:
                    observation['status'] = 'INCOMPLETE'
            return observation
        finally:
            engine.exec(name, ['rm', '-f', keys, held])


def _probe(engine: Podman, cell: dict, result: dict) -> None:
    facts, missing = result['facts'], result['missing']
    steps = cell['steps']
    distribution = cell['distribution']
    image = target_image.build(engine, distribution, image_tag='localhost/' + engine.context.run_id)
    facts['images'] = engine.context.environment['images_resolved']
    network = 'preflight-' + uuid4().hex[:12]
    engine.network_create(network, internal=True, disable_dns=True)
    facts['network'] = network
    roles = {'controller', *(role for step in steps for role in step['roles'])}
    clients = set().union(*(_clients(step) for step in steps))
    if clients:
        roles.add('client')
    # В All-in-One Панель и локальная нода занимают одну машину. Независимый
    # panel/install получает другую цель, даже если проверяются оба пути.
    roots = {step['step_id'] for step in steps}
    if {'aio/install', 'panel/install'} <= roots:
        roles.add('panel-only')
    names = {role: f'{network}-{role}' for role in sorted(roles - {'local-node'})}
    targets = facts['targets'] = {}
    host_keys = set()
    for role, name in names.items():
        if clients and role in ('client', 'receiver'):
            continue
        server = role in ('panel', 'panel-only') or role.startswith('remote-node-')
        engine.run(name, image, network, read_only_repo=False, privileged=False,
                   extra_args=['--cap-add=AUDIT_CONTROL', '--cap-add=SYS_RESOURCE'] if server else [])
        targets[role] = {'name': name, 'systemd': engine.wait_systemd(name)}
        if server:
            # Ключи из слоя openssh-server одинаковы у всех копий образа.
            engine.exec_bash(name, 'set -eu; rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub; '
                             'ssh-keygen -A; systemctl restart ssh.service')
            key = tuple(engine.exec(name, ['cat', '/etc/ssh/ssh_host_ed25519_key.pub']).stdout.split()[:2])
            if len(key) != 2 or key in host_keys:
                raise target_image.TargetImageError('Не подтверждена уникальность ключа сервера')
            host_keys.add(key)
            targets[role]['distinct_host_key'] = True
        targets[role]['before'] = _inspect(engine, name)
    if 'local-node' in roles:
        facts['local-node'] = names['panel']

    try:
        observed = facts['clients'] = start_client(engine, names['client'], network, clients) if clients else {}
        if clients and 'receiver' in names:
            data = network + '-data'
            engine.network_create(data, internal=True, disable_dns=True)
            facts['data_network'] = data
            facts['egress'] = measure_sources(engine, names, data)
        for role, name in names.items():
            if role in ('panel', 'panel-only') or role.startswith('remote-node-'):
                targets[role]['access'] = _access_control(engine, role, name, network, names['controller'], cell)
            if role.startswith('remote-node-'):
                address = engine.address(name, network)
                scan = engine.exec(names['panel'], ['ssh-keyscan', '-T', '5', '-t', 'ed25519', address], check=False)
                key = engine.exec(name, ['cat', '/etc/ssh/ssh_host_ed25519_key.pub']).stdout.split()[:2]
                records = [line.split() for line in scan.stdout.splitlines()
                           if line.strip() and not line.lstrip().startswith('#')]
                targets[role]['ssh_host_key_matches'] = (
                    scan.returncode == 0 and len(key) == 2 and records == [[address, *key]])
    finally:
        for target in targets.values():
            target['after'] = _inspect(engine, target['name'])

    for target in targets.values():
        for phase in ('before', 'after'):
            sample = target[phase]
            if sample['distribution'] != distribution or sample['list-unit-files'] or sample['list-units']:
                raise target_image.TargetImageError(f"{target['name']}: {phase}")

    verified = {'fresh-target'}
    if all(target['access']['status'] == 'PASS' and target.get('ssh_host_key_matches', True)
           for target in targets.values() if 'access' in target):
        verified.add('ssh')
        servers_checked = [target['access'] for target in targets.values() if 'access' in target]
        if servers_checked and all(access.get('cli', {}).get('verified') for access in servers_checked):
            verified.add('product-cli')
    else:
        missing.update({step['step_id']: 'Не подтверждён независимый вход оператора'
                        for step in steps if 'fresh-target' in step['capabilities']})
    servers = {'panel', 'remote-node-1', 'remote-node-2', 'remote-node-3'}
    if servers <= targets.keys():
        verified.add('four-targets')
    if facts.get('egress', {}).get('distinct'):
        verified.add('distinct-egress')
    facts['verified_capabilities'] = sorted(verified)
    for step in steps:
        reasons = []
        for client in sorted(_clients(step)):
            probe = observed.get(client, {})
            if not probe.get('verified'):
                reasons.append(f'Не подтверждена закреплённая версия клиента {client}')
        for capability in sorted(set(step['capabilities']) - verified):
            reasons.append(f'Не подтверждено: {capability}')
        if reasons:
            missing[step['step_id']] = '; '.join(reasons)


def _cleanup(engine: Podman, facts: dict) -> str:
    # Не используем принудительное удаление общих тегов и сетей с чужими
    # подключениями. Отказ чтения списка не равнозначен пустому списку.
    selector = ['--filter', f'label=gowave.e2e.run={engine.context.run_id}']
    leftovers = facts['leftovers'] = {}
    for kind, listing, removal in (
        ('containers', ['ps', '-aq'], ['rm', '-f']),
        ('volumes', ['volume', 'ls', '-q'], ['volume', 'rm']),
        ('networks', ['network', 'ls', '-q'], ['network', 'rm']),
        ('images', ['images', '-q'], ['rmi']),
    ):
        try:
            owned = engine._run([*listing, *selector]).stdout.split()
            if owned:
                engine._run([*removal, *owned], check=False)
            leftovers[kind] = engine._run([*listing, *selector]).stdout.split()
        except Exception as error:
            leftovers[kind] = type(error).__name__
    return 'TEARDOWN_FAILED' if any(leftovers.values()) else 'PASS'


def preflight(cell: dict, run_id: str) -> dict:
    """Возвращает только прямые нехватки; зависимости блокирует общий исполнитель."""
    facts = {'run_id': run_id, 'owner': f'preflight-{uuid4().hex}'}
    result = {'facts': facts, 'missing': {}, 'cleanup': 'PASS'}
    try:
        require_rootful()
        result['cleanup'] = 'TEARDOWN_FAILED'
        with TemporaryDirectory(prefix='gowave-preflight-') as scratch:
            root = Path(scratch)
            context = RunContext('preflight', root, 2700, run_id=facts['owner'], keep=True,
                                 distribution=cell['distribution'], secret_dir=root)
            engine = Podman(context)
            context.install_signal_handlers()
            try:
                _probe(engine, cell, result)
            finally:
                try:
                    result['cleanup'] = _cleanup(engine, facts)
                finally:
                    context.restore_signal_handlers()
    except Exception as error:
        # Не копировать в отчёт аргументы команд, вывод сборки или журнал цели.
        reason = str(error) if isinstance(error, PodmanUnavailable) else type(error).__name__
        if isinstance(error, OSError) and error.filename and 'gowave-preflight-' in str(error.filename):
            result['cleanup'] = 'TEARDOWN_FAILED'
        facts['error'] = reason
        result['missing'] = {step['step_id']: f'Предварительная проверка Podman: {reason}'
                             for step in cell['steps']}
    return result


def install(path: Path, cell: dict, archive: Path) -> dict:
    legacy = path / 'legacy'
    cases = cell['steps'][0]['legacy_observations']
    command = [sys.executable, '-m', 'tools.run_podman_e2e', '--topology', 'aio',
               '--distribution', cell['distribution'], '--runtime-archive', str(archive),
               '--only', ','.join(cases), '--artifact-root', str(legacy)]
    interrupted = []
    child = None

    def forward(signum, frame):
        if not interrupted:
            interrupted.append(signum)
            if child is not None:
                child.send_signal(signum)

    saved = {sig: signal.signal(sig, forward) for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    try:
        child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 start_new_session=True)
        if interrupted:
            child.send_signal(interrupted[0])
        child.wait()
    finally:
        for sig, handler in saved.items():
            signal.signal(sig, handler)
    files = list(legacy.glob('*/result.json'))
    facts = {'exit': child.returncode, 'status': 'INCOMPLETE', 'interrupted': bool(interrupted)}
    checkpoints = list(legacy.glob('*/first-failure.json'))
    if len(checkpoints) == 1:
        checkpoint = json.loads(checkpoints[0].read_bytes())
        if (checkpoint['run_id'] == checkpoints[0].parent.name and checkpoint['case_id'] in cases
                and set(checkpoint['planned']) == set(cases) and checkpoint['status'] == 'FAIL'):
            facts.update(status='FAIL', first_failure=checkpoint,
                         skipped=sorted(set(cases) - set(checkpoint['executed'])))
    runs = list(legacy.glob('podman-aio-*'))
    if len(runs) == 1:
        facts['cleanup'] = 'PASS'
        for query in (['ps', '-aq'], ['volume', 'ls', '-q'], ['network', 'ls', '-q']):
            try:
                listing = subprocess.run(['podman', *query, '--filter', 'label=gowave.e2e.run=' + runs[0].name],
                                         capture_output=True, timeout=30, check=True)
                if listing.stdout.strip():
                    facts['cleanup'] = 'TEARDOWN_FAILED'
            except (OSError, subprocess.SubprocessError) as error:
                facts.setdefault('cleanup_errors', []).append(type(error).__name__)
                facts['cleanup'] = 'TEARDOWN_FAILED'
    if len(files) != 1:
        return facts
    try:
        report = json.loads(files[0].read_bytes())
    except (OSError, ValueError):
        facts['unreadable_result'] = True
        return facts
    facts['result_v2'] = str(files[0].relative_to(path))
    expected = {key: cell['delivery'][key] for key in ('product_commit', 'runtime_archive_sha256',
                                                        'runtime_manifest_sha256')}
    expected['harness_commit'] = cell['harness_commit']
    if (report.get('schema') != 'gowave-podman-e2e-result/v2' or report.get('candidate') != expected
            or report['distribution'] != cell['distribution'] or report['reused']
            or report['plan']['selection_mode'] != 'selected' or set(report['plan']['filters']) != set(cases)
            or report['run_id'] != files[0].parent.name or len(report['cases']) != len(cases)):
        return facts
    observations = {item['id']: item for item in report['cases']}
    facts['cases'] = {name: item['status'] for name, item in observations.items()}
    if 'FAIL' in facts['cases'].values():
        facts['status'] = 'FAIL'
    if set(cases) != observations.keys():
        return facts
    endpoint = observations['AIO-01']['evidence']
    inventory = observations['DIST-RUNTIME']['evidence']
    facts.update(public_status=endpoint.get('public_status'), public_tls=endpoint.get('public_tls'),
                 manifest_sha256=inventory.get('manifest_sha256'), payload_files=inventory.get('payload_files'))
    facts['skipped'] = [name for name in cases if name not in report['executed']]
    if (not interrupted and not checkpoints and child.returncode == 0
            and report['overall'] == 'PASS' and set(facts['cases'].values()) == {'PASS'}
            and str(facts['public_status']) == '200' and facts['public_tls'] == 'TLSv1.3'
            and facts['manifest_sha256'] == cell['delivery']['runtime_manifest_sha256']
            and inventory.get('product_commit') == cell['source_commit']):
        facts['status'] = 'PASS'
    return facts
