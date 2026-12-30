"""Осмотр чистых гостей на независимых дисках изменений."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import tempfile
import time
import uuid

import yaml

from tools.podman_e2e.result_v2 import sha256_file

from .operator import Operator


LOCK = Path(__file__).resolve().parents[3] / 'tests/cases/qemu-images.lock.yaml'


def command(*args, **kwargs):
    return subprocess.run(args, capture_output=True, check=True, timeout=60, **kwargs).stdout


def image(distribution, root, facts):
    pin = yaml.safe_load(LOCK.read_bytes())['images'].get(distribution)
    if not pin:
        raise ValueError('Нет закрепления облачного образа')
    base = root / 'base.qcow2'
    if os.environ.get('GOWAVE_QEMU_IMAGE'):
        base = Path(os.environ['GOWAVE_QEMU_IMAGE']).resolve(strict=True)
    else:
        subprocess.run(['curl', '--proto', '=https', '--fail', '--silent', '--show-error', '--location',
                        '--max-time', '600', '--output', base, pin['url']], check=True)
        base.chmod(0o400)
    actual = sha256_file(base)
    facts['image'] = {**pin, 'actual': actual}
    if actual != pin['sha256']:
        raise ValueError('Неверная сумма облачного образа')
    info = json.loads(command('qemu-img', 'info', '--output=json', base))
    facts['image']['virtual_size'] = info['virtual-size']
    if (base.stat().st_mode & 0o222 or info['format'] != 'qcow2' or 'backing-filename' in info
            or not 0 < info['virtual-size'] <= 5 * 2**30):
        raise ValueError('Нужен самостоятельный образ qcow2 только для чтения не более 5 ГиБ')
    return base


def validate_seed(iso, serial=None, public=None):
    entries = command('bsdtar', '-tf', iso).decode().splitlines()
    if sorted(name for name in entries if name != '.') != ['meta-data', 'user-data']:
        raise ValueError('Неожиданный состав диска cloud-init')
    metadata = command('bsdtar', '-xOf', iso, 'meta-data')
    userdata = command('bsdtar', '-xOf', iso, 'user-data')
    prefix = b'#cloud-config\n'
    try:
        meta = json.loads(metadata)
        if not userdata.startswith(prefix):
            raise ValueError('Нет заголовка cloud-config')
        config = json.loads(userdata[len(prefix):])
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError('Некорректные данные cloud-init') from error
    if (not isinstance(meta, dict) or set(meta) != {'instance-id'}
            or not isinstance(meta['instance-id'], str) or not meta['instance-id']
            or (serial is not None and meta['instance-id'] != serial)):
        raise ValueError('Посторонние или неверные поля meta-data')
    if not isinstance(config, dict) or set(config) != {'disable_root', 'ssh_pwauth', 'users'}:
        raise ValueError('В cloud-init разрешены только доступ и сеть')
    if config['disable_root'] is not False or config['ssh_pwauth'] is not False:
        raise ValueError('Недопустимые настройки доступа cloud-init')
    users = config['users']
    if not isinstance(users, list) or len(users) != 1:
        raise ValueError('В cloud-init разрешён только root')
    access = users[0]
    if (not isinstance(access, dict) or set(access) != {'name', 'ssh_authorized_keys'}
            or access['name'] != 'root'):
        raise ValueError('Посторонние поля пользователя cloud-init')
    keys = access['ssh_authorized_keys']
    if (not isinstance(keys, list) or len(keys) != 1 or not isinstance(keys[0], str)
            or not keys[0].startswith('ssh-ed25519 ')
            or (public is not None and keys[0] != public)):
        raise ValueError('Неверный ключ доступа cloud-init')
    if public is not None and (metadata != json.dumps({'instance-id': serial}).encode()
                               or userdata != prefix + json.dumps(config).encode() + b'\n'):
        raise ValueError('Содержимое cloud-init не соответствует разрешённому доступу')


def seed(directory, serial):
    key = directory / 'identity'
    command('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', serial, '-f', key)
    public = key.with_suffix('.pub').read_text().strip()
    config = {'disable_root': False, 'ssh_pwauth': False,
              'users': [{'name': 'root', 'ssh_authorized_keys': [public]}]}
    allowed = {'meta-data': json.dumps({'instance-id': serial}).encode(),
               'user-data': b'#cloud-config\n' + json.dumps(config).encode() + b'\n'}
    for name, data in allowed.items():
        (directory / name).write_bytes(data)
    iso = directory / 'seed.iso'
    command('bsdtar', '-cf', iso, '--format', 'iso9660', '--options', 'iso9660:volume-id=cidata',
            '-C', directory, *allowed)
    validate_seed(iso, serial, public)
    iso.chmod(0o400)
    return iso


def query(directory, name, arguments=None):
    with socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(5)
        # Вложенная рабочая копия может превысить предел sun_path в 107 байт.
        fd = os.open(directory, os.O_DIRECTORY)
        try:
            channel.connect(f'/proc/self/fd/{fd}/qmp')
        finally:
            os.close(fd)
        with channel.makefile('rwb') as stream:
            if 'QMP' not in json.loads(stream.readline()):
                raise ValueError('Нет приветствия QMP')
            for call in ({'execute': 'qmp_capabilities'}, {'execute': name, 'arguments': arguments or {}}):
                stream.write(json.dumps(call).encode() + b'\n')
                stream.flush()
                while True:
                    response = json.loads(stream.readline())
                    if 'event' not in response:
                        break
                if 'return' not in response:
                    raise ValueError('QMP не подтвердил ' + call['execute'])
            return response['return']


def stop(process, facts):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(15)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
    facts['exit'] = process.returncode


def launch(stack, root, base, accelerator, role, facts, resources, services):
    directory = root / role
    directory.mkdir(mode=0o700)
    serial = uuid.uuid4().hex[:18]
    iso = seed(directory, serial)
    disk = directory / 'root.qcow2'
    command('qemu-img', 'create', '-f', 'qcow2', '-F', 'qcow2', '-b', base, disk, '5G')
    devices, fds = services.devices(stack, role, facts) if services else ([], [])
    cpus, gib = resources
    facts.update(requested_vcpus=cpus, requested_memory_bytes=gib * 2**30)
    process = subprocess.Popen(['qemu-system-x86_64', '-accel', accelerator, '-m', str(gib * 1024), '-smp', str(cpus),
        '-display', 'none', '-monitor', 'none', '-serial', 'file:console', '-qmp', 'unix:qmp,server=on,wait=off',
        '-drive', 'file=root.qcow2,if=none,id=root,format=qcow2', '-device', 'virtio-blk-pci,drive=root,serial=' + serial,
        '-cdrom', iso, '-netdev', 'user,id=mgmt,restrict=on,hostfwd=tcp:127.0.0.1:0-:22',
        '-device', 'virtio-net-pci,netdev=mgmt', *devices], cwd=directory, pass_fds=fds, stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=stack.enter_context((directory / 'stderr').open('wb')))
    stack.callback(stop, process, facts)
    facts.update(pid=process.pid, serial=serial, seed_sha256=sha256_file(iso))
    return process, directory


def inspect_guest(process, directory, facts):
    deadline = time.monotonic() + 300
    console = directory / 'console'
    while not (directory / 'qmp').exists():
        if process.poll() is not None or time.monotonic() >= deadline:
            raise ValueError('QEMU не запустил QMP')
        time.sleep(0.1)
    facts['kvm'] = query(directory, 'query-kvm')['enabled']
    facts['vcpus'] = len(query(directory, 'query-cpus-fast'))
    facts['memory_bytes'] = query(directory, 'query-memory-size-summary')['base-memory']
    block, = [item['inserted'] for item in query(directory, 'query-block') if item['device'] == 'root']
    disk = directory / block['file']
    if (not disk.samefile(directory / 'root.qcow2') or block['ro'] or block['backing_file_depth'] != 1
            or facts['vcpus'] != facts['requested_vcpus'] or facts['memory_bytes'] != facts['requested_memory_bytes']):
        raise ValueError('QMP не подтвердил диск изменений или ресурсы')
    facts['disk_inode'] = disk.stat().st_ino
    network = query(directory, 'human-monitor-command', {'command-line': 'info usernet'})
    forwarding = re.search(r'HOST_FORWARD\]\s+\d+\s+127\.0\.0\.1\s+(\d+)', network)
    if not forwarding:
        raise ValueError('QMP не подтвердил проброс SSH')
    port = int(forwarding[1])
    hosts = directory / 'known_hosts'
    while time.monotonic() < deadline and process.poll() is None:
        log = console.read_bytes() if console.exists() else b''
        if b'ED25519' in log:
            scan = subprocess.run(['ssh-keyscan', '-T', '3', '-p', str(port), '-t', 'ed25519', '127.0.0.1'],
                                  capture_output=True, timeout=8)
            if scan.returncode == 0:
                hosts.write_bytes(scan.stdout)
                fingerprint = command('ssh-keygen', '-lf', hosts).split()[1]
                if fingerprint in log:
                    facts['host_fingerprint'] = fingerprint.decode()
                    break
        time.sleep(1)
    else:
        facts['console_bytes'] = console.stat().st_size if console.exists() else 0
        raise ValueError('Нет подтверждения ключа SSH на консоли гостя')
    operator = Operator(directory.name, '127.0.0.1', directory / 'identity', hosts, port)
    facts['login'] = operator.login()
    if not facts['login']['authenticated']:
        raise ValueError('Вход SSH не подтверждён')
    probe = operator.run('''set -eu
cloud-init status --wait >/dev/null
cmp /var/lib/cloud/instance/user-data.txt /dev/stdin
. /etc/os-release
printf '%s-%s\\n' "$ID" "$VERSION_ID"
uname -r
cat /proc/sys/kernel/random/boot_id
lsblk -dnro SERIAL /dev/vda
lsblk -bdnro SIZE /dev/vda
journalctl -b -u cloud-final.service -o cat --no-pager > /run/gowave-cloud-final.log
wc -l < /run/gowave-cloud-final.log
getconf _NPROCESSORS_ONLN
awk '/^MemTotal:/ {print $2}' /proc/meminfo
test "$(wc -l < /proc/swaps)" -eq 1
test ! -e /var/lib/cloud/instance/scripts/runcmd
test ! -e /var/lib/cloud/instance/scripts/part-001
for item in /opt/gowave /opt/gowave-node /usr/local/bin/xray /etc/nginx; do test ! -e "$item"; done
systemctl list-unit-files --no-legend --no-pager > /run/gowave-inspect.units
if grep -Eq '^(gowave|xray|nginx)' /run/gowave-inspect.units; then exit 1; fi
''', payload=(directory / 'user-data').read_bytes(), timeout=120)
    facts['probe_exit'] = probe.returncode
    if probe.returncode:
        raise ValueError('Не подтверждена чистая загрузка гостя')
    distro, kernel, boot, serial, size, lines, cpus, memory = probe.stdout.decode().splitlines()
    facts.update(guest_cpus=int(cpus), guest_memory_kib=int(memory), active_swap_devices=0)
    total_kib = facts['memory_bytes'] // 1024
    if int(cpus) != facts['vcpus'] or not total_kib - 256 * 1024 <= int(memory) <= total_kib:
        raise ValueError('Гость не подтвердил ресурсы QEMU')
    facts.update(distribution=distro, kernel=kernel, boot_id=str(uuid.UUID(boot)), disk_serial=serial,
                 disk_bytes=int(size), journal_lines=int(lines))
    if serial != facts['serial'] or int(size) != 5 * 2**30 or not kernel or not int(lines):
        raise ValueError('Гость не подтвердил диск, ядро или журнал подготовки')
    return operator


def preflight(cell, owner, journey=None):
    facts = {'owner': owner, 'guests': {}}
    capability = {'fresh-target', 'ssh'}
    steps = cell['steps']
    network = journey is not None or steps[-1]['step_id'] == 'pilot/remote-exit'
    supported = {'panel', 'local-node', 'remote-node-1'}
    if network:
        capability.add('distinct-egress')
        supported.update(('client', 'receiver'))
    missing = {s['step_id']: 'Возможности ещё не подтверждены' for s in steps
               if set(s['capabilities']) - capability or set(s['roles']) - supported}
    accelerator = os.environ.get('GOWAVE_QEMU_ACCEL', 'kvm')
    def interrupted(signum, frame):
        raise InterruptedError(signum)
    handlers = {sig: signal.signal(sig, interrupted) for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)}
    root = None
    try:
        local = cell['identity_source'] == 'local' and not os.environ.get('CI') and not os.environ.get('GITHUB_ACTIONS')
        if accelerator not in ('kvm', 'tcg') or (accelerator != 'kvm' and not (local and cell['profile'] == 'diagnostic')):
            raise ValueError('Для ПСИ требуется KVM')
        mode = os.environ.get('GOWAVE_QEMU_RESOURCES', '1/1')
        resources = {'1/1': (1, 1), '1/2': (1, 2), '2/3': (2, 3)}.get(mode)
        if not resources or (mode != '1/1' and cell['profile'] != 'diagnostic'):
            raise ValueError('Недопустимый режим ресурсов QEMU для профиля')
        facts['resource_mode'] = mode
        workspace = Path('artifacts').resolve()
        workspace.mkdir(mode=0o700, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='gw-', dir=workspace) as tmp, ExitStack() as stack:
            root = Path(tmp)
            base = image(cell['distribution'], root, facts)
            roles = ('panel', 'remote-node-1')
            services = None
            operators = {}
            if network:
                from .qemu_network import start
                services = start(stack, root, cell, facts)
            guests = [launch(stack, root, base, accelerator, role, facts['guests'].setdefault(role, {}), resources,
                             services) for role in roles]
            for role, guest in zip(roles, guests, strict=True):
                data = facts['guests'][role]
                operators[role] = inspect_guest(*guest, data)
                if data['distribution'] != cell['distribution'] or data['kvm'] != (accelerator == 'kvm'):
                    raise ValueError('Не совпадает ОС или ускорение')
            for key in ('boot_id', 'disk_serial', 'host_fingerprint', 'disk_inode'):
                if len({item[key] for item in facts['guests'].values()}) != len(roles):
                    raise ValueError('Повтор идентичности гостя: ' + key)
            if services:
                services.measure(operators, facts)
            if journey is not None and not missing:
                journey(services, operators, facts)
    except Exception as error:
        trace = error.__traceback__
        facts['failure_path'] = []
        while trace:
            code = trace.tb_frame.f_code
            facts['failure_path'].append(f'{Path(code.co_filename).name}:{code.co_name}:{trace.tb_lineno}')
            trace = trace.tb_next
        facts['reason'] = str(error) if isinstance(error, ValueError) else type(error).__name__
        missing = {step['step_id']: facts['reason'] for step in steps}
    finally:
        for sig, previous in handlers.items():
            signal.signal(sig, previous)
    clean = (not root or not root.exists()) and all('exit' in data for data in facts['guests'].values() if 'pid' in data)
    if 'network_owner' in facts:
        clean = clean and 'leftovers' in facts and not any(facts['leftovers'].values())
        clean = clean and not any((Path('/sys/class/net') / link['tap']).exists()
                                  for data in facts['guests'].values() for link in data.get('links', []))
    return {'facts': facts, 'missing': missing, 'cleanup': 'PASS' if clean else 'TEARDOWN_FAILED'}


if __name__ == '__main__':
    import argparse
    import sys
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify-seed', type=Path, metavar='ISO')
    parser.add_argument('--serial')
    parser.add_argument('--qmp-dir', type=Path)
    parser.add_argument('--qmp-method')
    arguments = parser.parse_args()
    if arguments.verify_seed:
        try:
            validate_seed(arguments.verify_seed, arguments.serial)
        except (ValueError, subprocess.SubprocessError) as error:
            print(f'cloud-init отклонён: {error}', file=sys.stderr)
            raise SystemExit(1)
        print(json.dumps({'seed': 'valid'}, sort_keys=True))
    elif arguments.qmp_dir and arguments.qmp_method:
        try:
            value = query(arguments.qmp_dir, arguments.qmp_method)
        except (ValueError, OSError) as error:
            print(f'QMP недоступен: {error}', file=sys.stderr)
            raise SystemExit(1)
        print(json.dumps(value, sort_keys=True))
    else:
        parser.error('Укажите --verify-seed или --qmp-dir с --qmp-method')
