"""Вместимость стенда Panel-only на KVM. Не является зачётом ПСИ или восстановления."""
import argparse
from contextlib import ExitStack, contextmanager
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from uuid import UUID

from tools.podman_e2e import cascade_e2e as cascade, panel_only, preparation, topology
from tools.podman_e2e.runtime_distribution import prepare_support, verified_delivery
from ..pilot import receipt
from ..preparation import freeze, preparation as bind, write_record, write_text
from . import qemu, qemu_network
from .qemu_pair import Transport, deliver

GIB = 2**30
MIB = 2**20
ROLES = ('panel', 'remote-node-1', 'remote-node-2', 'remote-node-3')
DISTRIBUTIONS = ('debian-13', 'debian-12', 'ubuntu-24.04', 'ubuntu-26.04')
SIGNALS = (signal.SIGINT, signal.SIGHUP, signal.SIGTERM, signal.SIGALRM)


class Incomplete(RuntimeError):
    """Только постоянные коды причин, без строк из SSH, окружения и исключений."""


def require(condition, code):
    if not condition:
        raise Incomplete(code)


def host_sample(work):
    mem = {row[0][:-1]: int(row[1]) * 1024 for row in
           map(str.split, Path('/proc/meminfo').read_text().splitlines())}
    cpu = list(map(int, Path('/proc/stat').read_text().splitlines()[0].split()[1:9]))
    return {'at_ns': time.time_ns(), 'cpus': sorted(os.sched_getaffinity(0)),
            'cpu_total_ticks': sum(cpu), 'cpu_idle_ticks': cpu[3], 'load_1m': os.getloadavg()[0],
            'available_bytes': mem['MemAvailable'], 'swap_free_bytes': mem['SwapFree'],
            'swap_total_bytes': mem['SwapTotal'], 'disk_free_bytes': shutil.disk_usage(work).free}


def budget(work, roles, base_bytes, peaks, report):
    before = host_sample(work)
    layers = {r: min(5 * GIB, peaks[r] * 5 // 4 + 128 * MIB) if r in peaks else 5 * GIB for r in roles}
    disk = {'base_bytes': base_bytes, 'metadata_bytes': len(roles) * 64 * MIB,
            'services_bytes': 2 * GIB, 'materials_bytes': 512 * MIB,
            'cleanup_upload_bytes': GIB, 'layers_bytes': sum(layers.values())}
    memory = {'guests_bytes': len(roles) * GIB, 'qemu_bytes': len(roles) * 256 * MIB,
              'host_services_bytes': 2 * GIB}
    report.update(before=before, disk=disk, memory=memory, layer_limits=layers,
                  guest_cpus=before['cpus'][1:], reserved_cpus=before['cpus'][:1],
                  per_guest={'vcpus': 1, 'memory_bytes': GIB, 'disk_bytes': 5 * GIB})
    require(report['guest_cpus'], 'cpu_reserve')
    require(before['available_bytes'] >= sum(memory.values()), 'memory_reserve')
    require(before['disk_free_bytes'] >= sum(disk.values()), 'disk_reserve')


class Monitor:
    def __init__(self, root, report):
        self.root = root
        self.report = report
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.processes = {}
        self.failure = None
        self.thread = threading.Thread(target=self.watch)
        self.metrics = report['metrics'] = {'samples': 0, 'peak_rss_bytes': 0,
            'peak_disk_growth_bytes': 0, 'peak_memory_growth_bytes': 0, 'peak_layer_bytes': {}}

    def track(self, role, process):
        with self.lock:
            self.processes[role] = process

    def sample(self):
        with self.lock:
            current = host_sample(self.root)
            metrics = self.metrics
            metrics['samples'] += 1
            for name, field in [('disk', 'disk_free_bytes'), ('memory', 'available_bytes')]:
                key = f'peak_{name}_growth_bytes'
                metrics[key] = max(metrics[key], self.report['before'][field] - current[field])
            rss = 0
            for role in self.report['layer_limits']:
                disk = self.root / role / 'root.qcow2'
                if disk.exists():
                    peaks = metrics['peak_layer_bytes']
                    peaks[role] = max(peaks.get(role, 0), disk.stat().st_blocks * 512)
                    require(peaks[role] <= self.report['layer_limits'][role] + 64 * MIB, 'layer_budget')
                process = self.processes.get(role)
                if process is not None and process.poll() is None:
                    try:
                        rss += int(Path(f'/proc/{process.pid}/statm').read_text().split()[1]) * os.sysconf('SC_PAGE_SIZE')
                    except FileNotFoundError:
                        require(process.poll() is not None, 'process_sample')
            metrics['peak_rss_bytes'] = max(metrics['peak_rss_bytes'], rss)
            current['qemu_rss_bytes'] = rss
            require(current['disk_free_bytes'] >= self.report['disk']['cleanup_upload_bytes'], 'disk_exhaustion')
            require(current['available_bytes'] >= GIB, 'memory_exhaustion')
            require(rss <= self.report['memory']['guests_bytes'] + self.report['memory']['qemu_bytes'], 'qemu_rss')
            return current

    def watch(self):
        while not self.stop.wait(1):
            try:
                self.sample()
            except Exception as error:
                self.failure = error
                if not self.stop.is_set():
                    os.kill(os.getpid(), signal.SIGALRM)
                return

    def finish(self):
        self.stop.set()
        self.thread.join()
        if self.failure:
            raise self.failure
        self.sample()


@contextmanager
def defer_signals():
    # Не наследовать заблокированные сигналы в QEMU. Откладываем прерывание
    # только до регистрации процесса в ExitStack или до конца уборки.
    pending = []
    handlers = {sig: signal.signal(sig, lambda number, frame: pending.append(number)) for sig in SIGNALS}
    try:
        yield
    finally:
        for sig, previous in handlers.items():
            signal.signal(sig, previous)
        if pending and sys.exc_info()[0] is None:
            signal.raise_signal(pending[0])


@contextmanager
def guest_cpu_set(cpus):
    with defer_signals(), qemu.guest_cpu_set(cpus):
        yield


def validate_boot_list(roles, before, after, *, kvm=True):
    """Общий контракт смены процессов для одной машины и списка одного стенда."""
    require(roles and len(set(roles)) == len(roles) and set(before) == set(after) == set(roles), 'role_set')
    for role in roles:
        old, new = before[role], after[role]
        require(old['exit'] == 0 and old['kvm'] is kvm and new['kvm'] is kvm, 'shutdown_or_kvm')
        for field in ('disk_inode', 'disk_serial', 'kernel'):
            require(old[field] and old[field] == new[field], 'changed_' + field)
    for field in ('disk_inode', 'disk_serial'):
        require(len({row[field] for row in before.values()}) == len(roles), 'duplicate_' + field)
    for field in ('pid', 'boot_id'):
        values = [row[field] for cohort in (before, after) for row in cohort.values()]
        if field == 'boot_id':
            values = [UUID(value) for value in values]
        require(len(set(values)) == len(roles) * 2, 'duplicate_' + field)


def live_disk(process, directory, facts):
    require(process.poll() is None and process.pid == facts['pid'], 'guest_exit')
    require(qemu.query(directory, 'query-kvm')['enabled'] is True, 'kvm')
    block, = [item['inserted'] for item in qemu.query(directory, 'query-block') if item['device'] == 'root']
    disk = directory / block['file']
    require(not block['ro'] and block['backing_file_depth'] == 1 and disk.samefile(directory / 'root.qcow2')
            and disk.stat().st_ino == facts['disk_inode'], 'disk_binding')
    require(qemu.query(directory, 'query-status')['running'], 'guest_not_running')


def wait_cold_guest(process, directory, previous, operator, new):
    deadline = time.monotonic() + 300
    while not (directory / 'qmp').exists():
        require(time.monotonic() < deadline and process.poll() is None, 'cold_qmp')
        time.sleep(.1)
    new['kvm'] = qemu.query(directory, 'query-kvm')['enabled']
    new['disk_inode'] = (directory / 'root.qcow2').stat().st_ino
    live_disk(process, directory, new)
    new['vcpus'] = len(qemu.query(directory, 'query-cpus-fast'))
    new['memory_bytes'] = qemu.query(directory, 'query-memory-size-summary')['base-memory']
    require(new['vcpus'] == previous['vcpus'] and new['memory_bytes'] == previous['memory_bytes'], 'cold_resources')
    network = qemu.query(directory, 'human-monitor-command', {'command-line': 'info usernet'})
    port = int(re.search(r'HOST_FORWARD\]\s+\d+\s+127\.0\.0\.1\s+(\d+)', network)[1])
    # Смена порта не меняет закреплённый при первой загрузке ключ сервера.
    entries = [line.split() for line in operator.known_hosts.read_text().splitlines()]
    keys = {row[2] for row in entries if len(row) >= 3 and row[0] == f'[127.0.0.1]:{operator.port}'
            and row[1] == 'ssh-ed25519'}
    require(len(keys) == 1, 'ssh_pin')
    write_text(operator.known_hosts, f'[127.0.0.1]:{port} ssh-ed25519 {keys.pop()}')
    require(qemu.command('ssh-keygen', '-lf', operator.known_hosts).split()[1].decode()
            == previous['host_fingerprint'], 'cold_fingerprint')
    operator = replace(operator, port=port)
    while time.monotonic() < deadline and process.poll() is None:
        new['login'] = operator.login()
        if new['login']['authenticated']:
            break
        time.sleep(2)
    else:
        raise Incomplete('cold_login')
    result = operator.run('set -eu; cloud-init status --wait >/dev/null; uname -r; '
                          'cat /proc/sys/kernel/random/boot_id; lsblk -dnro SERIAL /dev/vda; '
                          'lsblk -bdnro SIZE /dev/vda; getconf _NPROCESSORS_ONLN; '
                          'awk \'/^MemTotal:/ {print $2}\' /proc/meminfo', timeout=120)
    result.check_returncode()
    kernel, boot, serial, size, cpus, memory = result.stdout.decode().splitlines()
    require(kernel == previous['kernel'] and serial == previous['disk_serial'], 'cold_identity')
    new.update(kernel=kernel, boot_id=str(UUID(boot)), disk_serial=serial, disk_bytes=int(size),
               guest_cpus=int(cpus), guest_memory_kib=int(memory))
    require(int(size) == previous['disk_bytes'] and int(cpus) == new['vcpus'] and
            new['memory_bytes'] - 256 * MIB <= int(memory) * 1024 <= new['memory_bytes'], 'guest_resources')
    return operator


def cold_boot(stack, roles, guests, operators, before, after, *, cpus, tap_fds=None, on_start=None, before_start=None):
    """Обновить процессы и SSH выбранных ВМ на действующем стенде без пересоздания сети и дисков."""
    require(roles and len(set(roles)) == len(roles) and set(roles) <= (guests.keys() & operators.keys() & before.keys())
            and not after and (tap_fds is None or set(roles) <= tap_fds.keys()), 'composition')
    require(cpus and set(cpus) < os.sched_getaffinity(0), 'cpu_reserve')
    before = {role: before[role] for role in roles}
    for role in roles:
        process, directory = guests[role]
        require(directory.name == operators[role].role == role, 'role_binding')
        live_disk(process, directory, before[role])
        result = operators[role].run('cat /proc/sys/kernel/random/boot_id; sync')
        result.check_returncode()
        require(result.stdout.decode().strip() == before[role]['boot_id'], 'early_reboot')
    for role in roles:
        result = operators[role].run('systemctl poweroff --no-block')
        before[role]['poweroff'] = result.returncode
        require(result.returncode in (0, 255), 'poweroff')
    deadline = time.monotonic() + 120
    for role in roles:
        process, directory = guests[role]
        before[role]['exit'] = process.wait(timeout=max(0, deadline - time.monotonic()))
        require(process.returncode == 0, 'shutdown')
        before[role]['ended_ns'] = time.time_ns()
    if before_start:
        before_start()
    for role in roles:
        previous, directory = guests[role]
        disk = directory / 'root.qcow2'
        require(not disk.is_symlink() and disk.stat().st_ino == before[role]['disk_inode'], 'disk_swap')
        (directory / 'qmp').unlink(missing_ok=True)
        new = after[role] = {}
        stderr = stack.enter_context((directory / 'cold-stderr').open('wb'))
        with guest_cpu_set(cpus):
            process = subprocess.Popen(previous.args, cwd=directory, pass_fds=tap_fds[role] if tap_fds else (),
                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=stderr)
            stack.callback(qemu.stop, process, new)
            new.update(pid=process.pid, started_ns=time.time_ns())
            guests[role] = process, directory
            if on_start:
                on_start(role, process)
    for role in roles:
        operators[role] = wait_cold_guest(*guests[role], before[role], operators[role], after[role])
        after[role]['cpus'] = sorted(os.sched_getaffinity(after[role]['pid']))
        require(after[role]['cpus'] == sorted(cpus), 'cold_cpu_affinity')
    validate_boot_list(roles, before, after)


def wait_nodes(product, numbers):
    expected = {f'node-{n}' for n in numbers}
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            status, body = cascade._panel_api(product, 'GET', '/api/nodes')
        except Incomplete:
            raise
        except RuntimeError:
            time.sleep(2)
            continue
        nodes = body.get('response')
        if isinstance(nodes, dict):
            nodes = nodes.get('nodes')
        if (status == 200 and isinstance(nodes, list) and len(nodes) == len(expected)
                and {item['name'] for item in nodes} == expected
                and all(item['isConnected'] is True and item.get('isXrayRunning', True) is True for item in nodes)):
            # Не все версии API публикуют isXrayRunning. Сам процесс на каждой
            # ноде должен владеть живым слушателем независимо от версии API.
            if all(product.host.podman.exec_bash(name,
                   'systemctl is-active --quiet gowave-node && ss -Hlnpt | grep -F rw-core',
                   check=False, timeout=10).returncode == 0 for name in sorted(expected)):
                return sorted(expected)
        time.sleep(2)
    raise Incomplete('node_sync')


def transfer(product, user, entry, target, report):
    host = product.host
    size = 16384
    address = (None, host.plan.data_node_ip, host.plan.data_second_node_ip, host.plan.data_third_node_ip)[target]
    selector = f'node-{entry},→,node-{target},VLESS-REALITY'
    response = cascade.wait_for_probe_ok(product, engine='xray', target_substr=selector, post_bytes=size,
        sub_url=f"https://{host.panel_domain}/api/sub/{user['shortUuid']}/v2ray-json", timeout_s=60)
    require(response.get('ok') and response['returncode'] == 0, 'xray')
    http = response['http']
    require(http['source_ip'] == address and re.fullmatch('[a-f0-9]{32}', http['request_id']), 'source')
    lines = (host.echo_dir / 'requests.jsonl').read_bytes().splitlines()
    require(all(r['request_id'] != http['request_id'] for r in report), 'replayed_request')
    sample = {'entry': entry, 'exit': target}
    receipt(lines, http['request_id'], address, sha256(b'A' * size).hexdigest(), size, sample)
    report.append(sample)


def routes(product, numbers, monitor, report):
    def dispatch(command):
        monitor.sample()
        status, _, _ = cascade._run_gowave_cli(product, 'cascade ' + command,
                                              extra_env=product.host.install_environment())
        require(status == 0, 'cascade_command')

    edges = [(2, 1), (2, 3), (1, 3)]
    selected = [(a, b) for a, b in edges if a in numbers and b in numbers]
    users = {}
    for entry, target in selected:
        name = f'route-{entry}-{target}'
        if len(selected) == 3 and entry == 1:
            dispatch('remove route-2-1 --yes')
            del users[2, 1]
        dispatch(f'add --entry node-{entry} --exit node-{target} --id {name} --no-recipients --yes')
        squad = cascade._panel_state(product)['cascades'][name]['client_squad_uuid']
        users[entry, target] = cascade._create_user_with_squads(product, f'cap_{entry}_{target}', [squad])
        if len(users) < min(2, len(selected)):
            continue
        dispatch('reapply --yes')
        report['active_nodes'] = wait_nodes(product, numbers)
        for edge, user in users.items():
            monitor.sample()
            transfer(product, user, *edge, report.setdefault('transfers', []))


def register(host, number, operator, report):
    address, domain, reality = {
        1: (host.plan.node_ip, host.node_domain, host.node_reality_domain),
        2: (host.plan.second_node_ip, topology.NODE2_DOMAIN, topology.NODE2_REALITY_DOMAIN),
        3: (host.plan.third_node_ip, topology.NODE3_DOMAIN, topology.NODE3_REALITY_DOMAIN),
    }[number]
    name = f'node-{number}'
    host.podman.targets[name] = operator
    host.pin_secondary_trust(name, address)
    outcome = host.node_add(name, address=address, node_domain=domain, reality_domain=reality,
                            protocol_pack=1, evidence_prefix=name)
    report[name] = {'exit': outcome.returncode, 'seconds': outcome.duration}
    if not outcome.ok:
        text = outcome.stdout + '\n' + outcome.stderr
        markers = ('Failed to fetch', 'Unable to locate package', 'Temporary failure resolving',
                   'Could not resolve', 'Connection timed out', 'Connection refused', 'Permission denied',
                   'Host key verification failed', 'No space left', 'Killed', 'curl: (', '429 Too Many',
                   '404 Not Found', '502 Bad Gateway', 'certbot', 'nginx', 'ACME', 'rollback')
        report[name]['markers'] = {key: text.count(key) for key in markers if key in text}
        report[name]['lines'] = len(text.splitlines())
        if 'Failed to fetch' in text:
            failures = [line for line in text.splitlines() if 'Failed to fetch' in line]
            report[name]['fetch_failures'] = [
                {'repository': next((domain for domain in ('deb.debian.org', 'security.debian.org', 'nginx.org',
                    'archive.ubuntu.com', 'security.ubuntu.com') if domain in line), 'other'),
                 'cause': next((word for word in ('404', '403', '429', '500', '502', '503', '504', 'timed out',
                    'Connection failed', 'Connection reset', 'Hash Sum mismatch', 'resolving', 'unexpected size')
                    if word in line.split('  ')[-1]), 'unknown')} for line in failures]
            report[name]['failure_stage'] = 'apt_download'
        report[name]['probes'] = {key: operator.run(command, timeout=15).returncode for key, command in (
            ('nginx', 'nginx -v'), ('certbot', 'certbot --version'), ('node', 'systemctl is-active --quiet gowave-node'),
            ('dns', 'getent hosts nginx.org'), ('oom', 'grep -qx "oom_kill 0" /proc/vmstat'),
            ('swap', 'swapon --noheadings --show | grep -q .'))}
        raise Incomplete('node_add')


def workload(stack, root, cell, base, archive, roles, report, monitor):
    state = {'guests': {}}
    report['state'] = state
    report['phase'] = 'services'
    host = qemu_network.start(stack, root, cell, state, panel_only=True)
    preparation.prepare_cell(host.context, host.podman)
    host.engine_client()
    guests, operators = {}, {}

    def launch(batch):
        for role in batch:
            monitor.sample()
            report['phase'] = 'launch-' + role
            row = state['guests'][role] = {}
            with guest_cpu_set(report['guest_cpus']):
                guests[role] = qemu.launch(stack, root, base, 'kvm', role, row, (1, 1), host)
            monitor.track(role, guests[role][0])
        for role in batch:
            report['phase'] = 'inspect-' + role
            row = state['guests'][role]
            operators[role] = qemu.inspect_guest(*guests[role], row)
            require(row['distribution'] == cell['distribution'] and row['kvm'] is True, 'os_or_kvm')
            require(re.fullmatch(r'[a-zA-Z0-9._+-]{1,128}', row['kernel']), 'kernel')
        for field in ('boot_id', 'disk_serial', 'disk_inode', 'host_fingerprint', 'pid'):
            require(len({row[field] for row in state['guests'].values()}) == len(guests), 'duplicate_' + field)
        report['phase'] = 'network'
        host.measure({role: operators[role] for role in batch}, state)

    launch(roles[:3])
    if len(roles) == 4:
        report['three_running'] = monitor.sample()
        for role in roles[:3]:
            live_disk(*guests[role], state['guests'][role])
        report['initial_sources'] = state['sources']
        launch(roles[3:])
        state['sources'].update({r: report['initial_sources'][r] for r in roles[:3]})
        require(len({s['source_sha256'] for s in state['sources'].values()}) == 5, 'distinct_sources')
    report['overlap_start'] = monitor.sample()
    host.operator = operators['panel']
    host.remote = operators[roles[1]]
    host.podman = Transport(host)
    product = panel_only.PanelOnlyProduct(host.podman, cell['distribution'])
    product.host = host
    report['phase'] = 'delivery'
    digest = deliver(host, archive, operators=operators.values())
    require(digest == cell['delivery']['runtime_archive_sha256'], 'archive')
    report['delivery_sha256'] = digest
    manifest = cell['delivery']['runtime_manifest_sha256']
    host.operator.run(f'printf "%s  %s\\n" {manifest} /repo/distribution.json | sha256sum -c -').check_returncode()
    report['manifest_sha256'] = manifest
    report['phase'] = 'install'
    outcome = host.install()
    report['install'] = {'exit': outcome.returncode, 'seconds': outcome.duration}
    require(outcome.ok, 'panel_install')
    support = root / 'support'
    prepare_support(Path(__file__).resolve().parents[3], support)
    payload = qemu.command('tar', '-czf', '-', '-C', support, 'tools')
    host.operator.run('set -eu; cd /repo; test ! -e tools; tar -xzf -; test ! -e /opt/gowave-node',
                      payload=payload).check_returncode()
    report['empty_panel'] = wait_nodes(product, [])
    numbers = [ROLES.index(role) for role in roles[1:]]
    for number in numbers:
        monitor.sample()
        report['phase'] = 'register-' + str(number)
        register(host, number, operators[ROLES[number]], report)
    report['active_nodes'] = wait_nodes(product, numbers)
    for role, operator in operators.items():
        result = operator.run("set -eu; awk '/^SwapTotal:/ {print $2}' /proc/meminfo; df -B1 --output=avail / | tail -1")
        result.check_returncode()
        swap, free = map(int, result.stdout.split())
        state['guests'][role].update(swap_kib=swap, free_bytes=free)
        require(1024**2 - 64 <= swap <= 1024**2 and free > 0, 'guest_swap_or_disk')
    report['phase'] = 'routes'
    routes(product, numbers, monitor, report)
    report['under_load'] = monitor.sample()
    for role in roles:
        row = state['guests'][role]
        live_disk(*guests[role], row)
        require(os.sched_getaffinity(row['pid']) == set(report['guest_cpus']), 'cpu_affinity')
        boot = operators[role].run('cat /proc/sys/kernel/random/boot_id')
        boot.check_returncode()
        require(boot.stdout.decode().strip() == row['boot_id'], 'unexpected_reboot')
    report['overlap_seconds'] = (report['under_load']['at_ns'] - report['overlap_start']['at_ns']) / 1e9
    if len(roles) == 4:
        require([(r['entry'], r['exit']) for r in report['transfers']] == [(2, 1), (2, 3), (2, 3), (1, 3)], 'routes')
        report['phase'] = 'cold_boot'
        cohort = tuple(report['cold_roles'])
        require(cohort == ROLES[:3], 'cold_composition')
        cold_boot(stack, cohort, guests, operators, state['guests'], report.setdefault('cold', {}),
                  cpus=report['guest_cpus'], tap_fds=host.tap_fds, before_start=monitor.sample,
                  on_start=monitor.track)
    report['phase'] = 'cleanup'


def trial(work, cell, base, archive, roles, peaks, report):
    report.update(roles=roles, cleanup='NOT_RUN')
    budget(work, roles, 0, peaks, report)  # Основа уже занимает место на разделе.
    root = monitor = None
    started = time.monotonic()
    try:
        stack = ExitStack()
        try:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=work, prefix='capacity-')))
            monitor = Monitor(root, report)
            with defer_signals():
                monitor.thread.start()
                stack.callback(monitor.finish)
            workload(stack, root, cell, base, archive, roles, report, monitor)
        finally:
            with defer_signals():
                if monitor is not None:
                    monitor.stop.set()
                stack.close()
    finally:
        state = report.get('state', {})
        # Не публиковать сырые ответы SSH даже при ошибке разбора гостя.
        for guest in state.get('guests', {}).values():
            for key, pattern in (('kernel', r'[a-zA-Z0-9._+-]{1,128}'), ('disk_serial', r'[a-f0-9]{18}'),
                                 ('distribution', re.escape(cell['distribution'])), ('dns_backend', 'resolved|resolv.conf')):
                if key in guest and not re.fullmatch(pattern, guest[key]):
                    guest[key] = 'invalid'
            for link in guest.get('links', []):
                link.pop('device', None)
                link.pop('neighbors', None)
        rows = list(state.get('guests', {}).values()) + list(report.get('cold', {}).values())
        clean = (root is None or not root.exists()) and all('exit' in row for row in rows if 'pid' in row)
        if 'network_owner' in state:
            clean = clean and 'leftovers' in state and not any(state['leftovers'].values())
            clean = clean and not any((Path('/sys/class/net') / link['tap']).exists()
                                      for row in rows for link in row.get('links', []))
        report.update(cleanup='PASS' if clean else 'TEARDOWN_FAILED', after=host_sample(work),
                      seconds=round(time.monotonic() - started, 3))
    require(clean, 'cleanup')
    require(set(report['metrics']['peak_layer_bytes']) == set(roles), 'missing_peaks')


def run(args, result):
    github = bool(os.getenv('CI') or os.getenv('GITHUB_ACTIONS'))
    plan = {'environment': 'qemu', 'profile': 'diagnostic', 'identity_source': 'github' if github else 'local',
            'cells': [{'distribution': args.distribution, 'steps': ['capacity', 'cold-list'], 'roles': list(ROLES)}]}
    require(os.access('/dev/kvm', os.R_OK | os.W_OK) and os.geteuid() == 0, 'root_or_kvm')
    result['phase'] = 'verify'
    with verified_delivery(args.runtime_archive) as (delivery, archive):
        context = bind(plan, delivery, args.preparation)
        (_, cell), = freeze(plan, context, args.output / 'plan')
        result['expected'] = cell
        with tempfile.TemporaryDirectory(dir=args.output.parent, prefix='.capacity-work-') as temporary:
            work = Path(temporary)
            result['phase'] = 'budget'
            # Неизвестный размер загрузки оценивается заранее, закреплённая локальная основа уже размещена.
            download = 0 if os.getenv('GOWAVE_QEMU_IMAGE') else 2 * GIB
            budget(work, ROLES[:3], download, {}, result.setdefault('initial_budget', {}))
            base = qemu.image(args.distribution, work, result)
            result['base_bytes'] = base.stat().st_blocks * 512
            require(not download or result['base_bytes'] <= download, 'base_budget')
            peaks = {}
            result['phase'] = 'calibration'
            result['calibration'] = []
            for roles in (ROLES[:3], (ROLES[0], ROLES[2], ROLES[3]), (ROLES[0], ROLES[1], ROLES[3])):
                report = {}
                result['calibration'].append(report)
                trial(work, cell, base, archive, roles, {}, report)
                for role, size in report['metrics']['peak_layer_bytes'].items():
                    peaks[role] = max(peaks.get(role, 0), size)
                write_record(args.output / 'capacity.json', result)
            result['phase'] = 'simultaneous'
            result['simultaneous'] = {'cold_roles': args.cold_roles.split(',')}
            trial(work, cell, base, archive, ROLES, peaks, result['simultaneous'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--distribution', choices=DISTRIBUTIONS, required=True)
    parser.add_argument('--runtime-archive', type=Path, required=True)
    parser.add_argument('--preparation', type=Path)
    parser.add_argument('--cold-roles', choices=[','.join(ROLES[:3])], default=','.join(ROLES[:3]))
    parser.add_argument('--output', type=Path, required=True, help='Новый каталог на разделе для дисков гостей')
    parser.add_argument('--job-start', type=int, help='Время начала задания GitHub в секундах Unix')
    args = parser.parse_args()
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, mode=0o700, exist_ok=False)
    result = {'schema': 'qemu-capacity/v1', 'status': 'INCOMPLETE', 'distribution': args.distribution,
              'before': host_sample(args.output), 'phase': 'preflight'}
    started = time.time()

    def interrupt(signum, frame):
        for sig in SIGNALS:
            signal.signal(sig, signal.SIG_IGN)
        result['signal'] = signum
        raise Incomplete('interrupted')

    for sig in SIGNALS:
        signal.signal(sig, interrupt)
    try:
        github = bool(os.getenv('CI') or os.getenv('GITHUB_ACTIONS'))
        require(not github or args.job_start is not None, 'job_start')
        start = args.job_start if args.job_start is not None else int(started)
        require(0 <= started - start < 3300, 'job_budget')
        result['job_start'] = start
        signal.setitimer(signal.ITIMER_REAL, 3300 - (started - start))
        run(args, result)
        result['phase'] = 'complete'
        result['status'] = 'MEASURED' if github else 'DIAGNOSTIC'
    except Exception as error:
        result['reason'] = str(error) if isinstance(error, Incomplete) else type(error).__name__
        trace = error.__traceback__
        result['failure_path'] = []
        while trace:
            code = trace.tb_frame.f_code
            result['failure_path'].append(f'{Path(code.co_filename).name}:{code.co_name}:{trace.tb_lineno}')
            trace = trace.tb_next
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        for sig in SIGNALS:
            signal.signal(sig, signal.SIG_IGN)
        if 'signal' in result:
            result['status'] = 'INCOMPLETE'
        result.update(after=host_sample(args.output), seconds=round(time.time() - started, 3))
        write_record(args.output / 'capacity.json', result)
    print(json.dumps({'status': result['status'], 'phase': result['phase'], 'reason': result.get('reason')}))
    return 1 if result['status'] == 'INCOMPLETE' else 0


if __name__ == '__main__':
    raise SystemExit(main())
