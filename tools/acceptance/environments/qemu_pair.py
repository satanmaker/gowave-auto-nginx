"""Пилот в гостях; команды целей идут через SSH, службы остаются вне ВМ."""
from hashlib import sha256
import json
import os
from pathlib import Path
import shlex
import subprocess
from tempfile import NamedTemporaryFile
import tempfile
import time
from uuid import UUID

from tools.podman_e2e import multi_node, topology
from tools.podman_e2e.runtime_distribution import prepare_support
from ..pilot import registration
from ..preparation import write_record
from .qemu import preflight


class Transport:
    def __init__(self, host):
        self.engine = host.podman
        self.targets = {host.target_name: host.operator}
        if getattr(host, 'remote', None) is not None:
            self.targets[host.node_name] = host.remote
        if hasattr(host, 'remote2'):
            self.targets[host.node2_name] = host.remote2
        if hasattr(host, 'remote3'):
            self.targets[host.node3_name] = host.remote3

    def __getattr__(self, name):
        return getattr(self.engine, name)

    def exec(self, name, argv, check=True, input_text=None, timeout=120):
        if name not in self.targets:
            return self.engine.exec(name, argv, check=check, input_text=input_text, timeout=timeout)
        result = self.targets[name].run(shlex.join(argv), payload=(input_text or '').encode(), timeout=timeout)
        if check and result.returncode:
            if argv[0] == 'curl':
                raise ValueError(f'{self.targets[name].role}: curl exit={result.returncode}')
            raise RuntimeError('Не выполнена команда гостя')
        return subprocess.CompletedProcess([name], result.returncode, result.stdout.decode(), result.stderr.decode())

    def copy(self, source, destination, timeout=120):
        name, _, path = destination.partition(':')
        if name not in self.targets:
            return self.engine.copy(source, destination, timeout=timeout)
        container, separator, _ = source.partition(':')
        if separator and container and not Path(source).exists():
            handle, local = tempfile.mkstemp(prefix='gowave-copy-')
            os.close(handle)
            try:
                self.engine.copy(source, local, timeout=timeout)
                data = Path(local).read_bytes()
            finally:
                try:
                    os.unlink(local)
                except FileNotFoundError:
                    pass
        else:
            data = Path(source).read_bytes()
        result = self.targets[name].upload(path, data)
        result.check_returncode()
        return result

    def exec_bash(self, name, script, check=True, input_text=None, timeout=120):
        return self.exec(name, ['bash', '-lc', script], check, input_text, timeout)


def deliver(host, archive, *, operators=None):
    data = archive.read_bytes()
    digest = sha256(data).hexdigest()
    for operator in operators if operators is not None else (host.operator, host.remote):
        operator.run(f'mkdir -p {topology.CA_MOUNT}').check_returncode()
        for name in (topology.CA_FILE_NAME, topology.ISSUED_ROOT_NAME, topology.ACME_CA_BUNDLE_NAME):
            operator.upload(Path(topology.CA_MOUNT) / name, (host._ca_dir / name).read_bytes()).check_returncode()
    host.operator.upload('/root/runtime.tar.gz', data).check_returncode()
    host.operator.run(f'set -eu; cd /root; printf "%s  runtime.tar.gz\\n" {digest} | sha256sum -c -; '
                      'mkdir /repo; tar -xzf runtime.tar.gz -C /repo; test -f /repo/gowave-auto.sh').check_returncode()
    return digest


def deliver_ingress_probe(support, operators):
    probe = Path('/repo/tools/podman_e2e/ingress_probe.py')
    data = (support / probe.relative_to('/repo')).read_bytes()
    digest = sha256(data).hexdigest()
    for role, operator in operators.items():
        if role != 'panel':
            operator.run(f'mkdir -p {probe.parent}').check_returncode()
            operator.upload(probe, data).check_returncode()
        operator.run(f'printf "%s  %s\\n" {digest} {probe} | sha256sum -c -').check_returncode()
    return digest


def fetch_subscription(host, panel):
    directory = topology.PAYLOAD_MOUNT
    host.operator.run(f'mkdir -p -m 700 {directory}').check_returncode()
    served = panel.collect_subscriptions('pilot/remote-exit')['representations']
    from tools.podman_e2e.panel_surface import REPRESENTATIONS
    for key, _, _ in REPRESENTATIONS:
        save_payload(host, key + '.payload', served[key])


def save_payload(host, name, served):
    source = f'{topology.PAYLOAD_MOUNT}/{name}'
    result = host.operator.run(f'test ! -L {source} && test -f {source} && cat {source}')
    result.check_returncode()
    if not result.stdout or sha256(result.stdout).hexdigest() != served['sha256']:
        raise AssertionError('Подписка изменилась при доставке из ВМ')
    with NamedTemporaryFile(dir=host.payload_dir, delete=False) as target:
        target.write(result.stdout)
        target.flush()
        os.fsync(target.fileno())
    os.replace(target.name, host.payload_dir / name)
    fd = os.open(host.payload_dir, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def reboot_pair(operators, state, facts):
    from .qemu import query
    started = time.monotonic()
    boots = {guest['boot_id'] for guest in state['guests'].values()}
    for role, operator in operators.items():
        result = operator.run('systemctl reboot --no-block')
        facts[role] = {'command_exit': result.returncode}
        if result.returncode not in (0, 255):
            raise AssertionError('Отказ команды перезагрузки')
    for role, operator in operators.items():
        guest = state['guests'][role]
        current = facts[role]
        while time.monotonic() - started < 300:
            time.sleep(2)
            try:
                result = operator.run('cat /proc/sys/kernel/random/boot_id', timeout=8)
            except subprocess.TimeoutExpired:
                continue
            if not result.returncode and result.stdout.strip().decode() != guest['boot_id']:
                break
        else:
            raise AssertionError('Не подтверждена новая загрузка гостя')
        boot = str(UUID(result.stdout.strip().decode()))
        directory = operator.identity.parent
        if not Path(f"/proc/{guest['pid']}/cwd").samefile(directory):
            raise AssertionError('После перезагрузки изменился процесс ВМ')
        current['pid'] = guest['pid']
        block, = [item['inserted'] for item in query(directory, 'query-block') if item['device'] == 'root']
        disk = directory / block['file']
        if block['ro'] or block['backing_file_depth'] != 1 or not disk.samefile(directory / 'root.qcow2'):
            raise AssertionError('После перезагрузки изменилось подключение корневого диска')
        result = operator.run('set -eu; cloud-init status --wait >/dev/null; uname -r; '
                              'lsblk -dnro SERIAL /dev/vda; awk \'/^SwapTotal:/ {print $2}\' /proc/meminfo',
                              timeout=120)
        result.check_returncode()
        kernel, serial, swap = result.stdout.decode().splitlines()
        if kernel != guest['kernel'] or serial != guest['disk_serial']:
            raise AssertionError('После перезагрузки изменилось ядро или серийный номер диска')
        current.update(boot_id=boot, previous_boot_id=guest['boot_id'], kernel=kernel, disk_serial=serial,
                       disk_inode=disk.stat().st_ino, login=operator.login(), swap_kib=int(swap),
                       kvm=query(directory, 'query-kvm')['enabled'])
        if (boot in boots or current['disk_inode'] != guest['disk_inode']
                or not current['login']['authenticated'] or current['kvm'] != guest['kvm']):
            raise AssertionError('Не подтверждена перезагрузка на прежнем диске')
        boots.add(boot)
    facts['seconds'] = round(time.monotonic() - started, 3)


def execute(path, cell, archive):
    observed = {}

    def journey(host, operators, state):
        host.operator = operators['panel']
        host.remote = operators['remote-node-1']
        host.podman = Transport(host)
        context = host.context
        context.artifact_dir = path / 'pair'
        context.artifact_dir.mkdir(mode=0o700)
        transfer = cell['steps'][-1]['step_id'] == 'pilot/remote-exit'
        if transfer:
            from tools.podman_e2e import preparation
            preparation.prepare_cell(context, host.podman)
            host.engine_client()
        state['delivery_sha256'] = deliver(host, archive)
        if state['delivery_sha256'] != cell['delivery']['runtime_archive_sha256']:
            raise ValueError('Архив не совпадает с планом')
        identity = json.dumps({field: cell[field] for field in ('campaign_id', 'run_id', 'ci_run_id',
                              'ci_run_attempt', 'distribution', 'delivery')}, sort_keys=True).encode()
        host.operator.upload('/root/acceptance-identity.json', identity).check_returncode()

        def verify_placement():
            manifest = cell['delivery']['runtime_manifest_sha256']
            digest = sha256(identity).hexdigest()
            host.operator.run(f'printf "%s  %s\\n" {manifest} /repo/distribution.json '
                              f'{digest} /root/acceptance-identity.json | sha256sum -c -').check_returncode()
            state['identity_sha256'] = digest
            state['manifest_sha256'] = manifest

        verify_placement()
        product = multi_node.MultiNodeProduct(host.podman, cell['distribution'], panel_pack=1, node_pack=1)
        key = 'aio/install'
        observed[key] = {'status': 'INCOMPLETE', 'facts': {}}
        try:
            from .qemu import measure_phase
            with measure_phase(state, operators, 'install', key):
                install = product.panel.install(host=host)
            product.topology = host
            observed[key] = {'status': 'PASS', 'facts': {'exit': install['install_returncode'],
                             'access': host.logins(), 'panel_version': install['panel_version']}}
            write_record(path / 'pair-steps.json', observed)
            key = 'pilot/register'
            observed[key] = {'status': 'INCOMPLETE', 'facts': {}}
            support = host.operator.identity.parent / 'support'
            prepare_support(Path(__file__).resolve().parents[3], support)
            payload = subprocess.check_output(['tar', '-czf', '-', '-C', support, 'tools'])
            probe = 'tools/podman_e2e/panel_surface.py'
            probe_sha = sha256((support / probe).read_bytes()).hexdigest()
            host.operator.run(f'set -eu; cd /repo; test ! -e tools; tar -xzf -; '
                              f'printf "%s  %s\\n" {probe_sha} {probe} | sha256sum -c -',
                              payload=payload).check_returncode()
            state['panel_probe_sha256'] = probe_sha
            product.trust = host.pin_node_trust()
            with measure_phase(state, operators, 'register', key):
                evidence = multi_node.case_node_registration(product)
            nodes = multi_node.case_cluster_nodes(product)
            hosts = multi_node.case_cluster_hosts(product)
            squad = multi_node.case_cluster_squad(product)
            facts = registration(evidence, nodes, hosts, squad, host.logins())
            observed[key] = {'status': 'PASS', 'facts': facts}
            if transfer:
                from .podman_traffic import remote_exit
                write_record(path / 'pair-steps.json', observed)
                key = 'pilot/remote-exit'
                observed[key] = {'status': 'INCOMPLETE', 'facts': {}}
                state['ingress_probe_sha256'] = deliver_ingress_probe(support, operators)
                fetch_subscription(host, product.panel)
                with measure_phase(state, operators, 'transfer', key):
                    measured = remote_exit(product, path, cell, observed[key]['facts'])
                facts = observed[key]['facts']
                write_record(path / 'pair-steps.json', observed)
                with measure_phase(state, operators, 'reboot', key):
                    reboot_pair(operators, state, facts.setdefault('reboot', {}))
                    verify_placement()
                    state['placement_after_reboot'] = True
                    ready = state['service_recovery'] = {'samples': []}
                    started = time.monotonic()
                    while time.monotonic() - started < 90:
                        sample = {'seconds': round(time.monotonic() - started, 3)}
                        ready['samples'].append(sample)
                        for role, operator in operators.items():
                            probe = operator.run("ss -H -ltnp 'sport = :8443'", timeout=8)
                            sample[role] = not probe.returncode and b'rw-core' in probe.stdout
                        if all(sample[role] for role in operators):
                            break
                        time.sleep(2)
                    else:
                        raise AssertionError('После перезагрузки не восстановились входы REALITY')
                    nodes = product.wait_for_nodes(key, expected=2)['nodes']
                    ready['connected_count'] = nodes['connected_count']
                    ready['seconds'] = round(time.monotonic() - started, 3)
                requests = {facts['client']['request_id']}
                for phase in ('saved', 'renewed'):
                    stage = path / phase
                    stage.mkdir(mode=0o700)
                    context.artifact_dir = stage
                    sample = facts[phase] = {}
                    write_record(path / 'pair-steps.json', observed)
                    if phase == 'renewed':
                        host.operator.run(f'mv -T {topology.PAYLOAD_MOUNT} /payloads-before-reboot').check_returncode()
                        product.panel._subscriptions = None
                        fetch_subscription(host, product.panel)
                    del host.transfer_result
                    with measure_phase(state, operators, phase, key):
                        remote_exit(product, stage, cell, sample)
                    request = sample['client']['request_id']
                    if request in requests:
                        raise AssertionError('Повтор идентификатора передачи после перезагрузки')
                    requests.add(request)
                observed[key].update(status='PASS', measurements=[measured])
        except Exception as error:
            if 'reboot' in observed[key]['facts']:
                diagnostic = state['after_reboot'] = {}
                for role, operator in operators.items():
                    sample = diagnostic[role] = {}
                    for field, command in (
                            ('networkd', 'systemctl is-active --quiet systemd-networkd'),
                            ('dns', f'getent ahostsv4 {host.panel_domain}'),
                            ('listener', 'ss -H -ltn sport = :443 | wc -l'),
                            ('route', f'ip -j route get {host.plan.data_echo_ip}'),
                            ('addresses', 'ip -j -4 address show')):
                        try:
                            result = operator.run(command, timeout=8)
                            sample[field] = result.returncode
                            if result.returncode:
                                continue
                            if field == 'route':
                                sample['device'] = json.loads(result.stdout)[0]['dev']
                            if field == 'addresses':
                                sample['interfaces'] = [row['ifname'] for row in json.loads(result.stdout)]
                            if field == 'listener':
                                sample['listeners'] = int(result.stdout)
                        except (OSError, ValueError, KeyError, IndexError, subprocess.SubprocessError) as problem:
                            sample[field] = type(problem).__name__
            terminal = getattr(host, 'terminal_failure', {})
            failed = isinstance(error, AssertionError) or terminal.get('exit') not in (0, 255, None)
            observed[key].update(status='FAIL' if failed else 'INCOMPLETE',
                                 reason=terminal.get('reason', type(error).__name__))
            if terminal:
                observed[key]['facts']['terminal'] = terminal
            raise
        finally:
            write_record(path / 'pair-steps.json', observed)

    result = preflight(cell, cell['run_id'], journey)
    write_record(path / 'pair-state.json', result)
    return observed, result['cleanup']
