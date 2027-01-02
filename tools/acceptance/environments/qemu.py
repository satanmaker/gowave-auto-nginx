"""Осмотр чистых гостей на независимых дисках изменений."""
from contextlib import ExitStack, contextmanager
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
    facts['cpu_model'] = 'host' if accelerator == 'kvm' else 'max'
    process = subprocess.Popen(['qemu-system-x86_64', '-accel', accelerator, '-cpu', facts['cpu_model'],
                                '-m', str(gib * 1024), '-smp', str(cpus),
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
    while time.monotonic() < deadline and process.poll() is None:
        login = facts['login'] = operator.login()
        if login['authenticated']:
            break
        if login['exit'] != 255 or login['key_rejected']:
            raise ValueError('Вход SSH не подтверждён')
        facts.setdefault('startup_ssh_failures', []).append(login)
        time.sleep(2)
    else:
        raise ValueError('SSH не готов к входу до окончания загрузки')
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
    if (serial != facts['serial'] or int(size) != 5 * 2**30 or not int(lines)
            or not re.fullmatch(r'[a-zA-Z0-9._+-]{1,128}', kernel) or distro not in yaml.safe_load(LOCK.read_bytes())['images']):
        raise ValueError('ВМ не подтвердила ОС, диск, ядро или журнал подготовки')
    facts.update(distribution=distro, kernel=kernel, boot_id=str(uuid.UUID(boot)), disk_serial=serial,
                 disk_bytes=int(size), journal_lines=int(lines))
    return operator


def _kept_root(workspace):
    return Path(workspace) / 'qemu-kept'


def _private_snapshot_path(path):
    if path.is_symlink():
        return False
    metadata = path.stat()
    return metadata.st_uid == os.geteuid() and not metadata.st_mode & 0o077


def _load_kept(workspace, ident, distribution=None):
    import math
    if not isinstance(ident, str) or not re.fullmatch(r'[0-9a-f]{16}', ident):
        raise ValueError('Недопустимый ID снимка QEMU')
    root = _kept_root(workspace)
    if not root.is_dir() or not _private_snapshot_path(root):
        raise ValueError('Каталог снимков QEMU недоступен или открыт другим')
    directory = root / ident
    if not directory.is_dir() or not _private_snapshot_path(directory):
        raise ValueError('Снимок QEMU не найден или открыт другим')
    state_path = directory / 'state.json'
    if not state_path.is_file() or not _private_snapshot_path(state_path):
        raise ValueError('Нет описания снимка QEMU')
    try:
        state = json.loads(state_path.read_text(encoding='utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError('Повреждённое описание снимка QEMU') from error
    if (not isinstance(state, dict) or state.get('schema') != 'gowave-qemu-kept/v1'
            or state.get('id') != ident):
        raise ValueError('Неизвестный формат снимка QEMU')
    if distribution is not None and state.get('distribution') != distribution:
        raise ValueError('Снимок QEMU относится к другой ОС')
    if (not isinstance(state.get('expires_at'), (int, float)) or not math.isfinite(state['expires_at'])
            or state['expires_at'] <= time.time()):
        raise ValueError('Срок хранения снимка QEMU истёк')
    if not isinstance(state.get('guests'), dict) or set(state['guests']) != {'panel', 'remote-node-1'}:
        raise ValueError('Неполный состав снимка QEMU')
    return directory, state


def _shutdown_for_snapshot(guests, operators):
    for process, directory in guests:
        if process.poll() is not None:
            continue
        operator = operators.get(directory.name)
        try:
            if operator is not None:
                operator.run('sync', timeout=20)
        except (OSError, subprocess.SubprocessError):
            pass
        try:
            query(directory, 'system_powerdown')
        except (ValueError, OSError):
            pass
    deadline = time.monotonic() + 120
    for process, directory in guests:
        if process.poll() is not None:
            continue
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            process.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            break


def _keep_snapshot(root, facts, cell, workspace):
    import shutil
    kept_base = _kept_root(workspace)
    kept_base.mkdir(mode=0o700, exist_ok=True)
    if not _private_snapshot_path(kept_base):
        raise ValueError('Каталог снимков QEMU открыт другим')
    ident = uuid.uuid4().hex[:16]
    target = kept_base / ident
    target.mkdir(mode=0o700)
    try:
        guests = {}
        for role in ('panel', 'remote-node-1'):
            source = root / role
            destination = target / role
            destination.mkdir(mode=0o700)
            for name in ('root.qcow2', 'identity', 'identity.pub', 'known_hosts', 'user-data', 'seed.iso'):
                item = source / name
                if not item.is_file():
                    raise ValueError('Для снимка QEMU не хватает файла гостя')
                if name == 'root.qcow2':
                    subprocess.run(['qemu-img', 'convert', '-f', 'qcow2', '-O', 'qcow2', item, destination / name],
                                   capture_output=True, check=True, timeout=300)
                else:
                    shutil.copyfile(item, destination / name)
                os.chmod(destination / name, 0o600)
            guest = facts['guests'].get(role, {})
            guests[role] = {'disk_serial': guest.get('serial', guest.get('disk_serial')),
                            'boot_id': guest.get('boot_id'), 'kernel': guest.get('kernel'),
                            'distribution': guest.get('distribution')}
        now = time.time()
        state = {'schema': 'gowave-qemu-kept/v1', 'id': ident, 'owner': facts.get('owner'),
                 'distribution': cell['distribution'], 'created_at': now,
                 'expires_at': now + float(cell['keep_hours']) * 3600,
                 'harness_commit': cell.get('harness_commit'), 'guests': guests}
        with tempfile.NamedTemporaryFile('w', encoding='utf-8', dir=target, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(json.dumps(state, ensure_ascii=False, sort_keys=True))
            stream.write('\n')
            stream.flush()
            os.fchmod(stream.fileno(), 0o600)
            os.fsync(stream.fileno())
        os.replace(temporary, target / 'state.json')
        descriptor = os.open(target, os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except Exception:
        shutil.rmtree(target, ignore_errors=True)
        raise
    return {'id': ident, 'expires_at': state['expires_at']}


def _copy_kept_guest(snapshot, state, role, root):
    import shutil
    if not _private_snapshot_path(snapshot / role) or not re.fullmatch(
            r'[0-9a-f]{18}', state['guests'][role].get('disk_serial') or ''):
        raise ValueError('Недопустимый каталог или номер диска снимка QEMU')
    target = root / role
    target.mkdir(mode=0o700)
    for name in ('root.qcow2', 'identity', 'identity.pub', 'known_hosts', 'user-data', 'seed.iso'):
        source = snapshot / role / name
        if not source.is_file() or not _private_snapshot_path(source):
            raise ValueError('Неполный снимок QEMU')
        shutil.copyfile(source, target / name)
        os.chmod(target / name, 0o600)
    return target


@contextmanager
def guest_cpu_set(cpus):
    original = os.sched_getaffinity(0)
    pending = []
    handlers = {sig: signal.signal(sig, lambda number, frame: pending.append(number))
                for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)}
    try:
        os.sched_setaffinity(0, cpus)
        yield
    finally:
        os.sched_setaffinity(0, original)
        for sig, previous in handlers.items():
            signal.signal(sig, previous)
    if pending:
        signal.raise_signal(pending[0])


def _launch_kept(stack, root, state, role, facts, resources):
    directory = root / role
    serial = state['guests'][role]['disk_serial']
    disk = directory / 'root.qcow2'
    info = json.loads(command('qemu-img', 'info', '--output=json', disk))
    if info.get('format') != 'qcow2' or 'backing-filename' in info or info.get('virtual-size') != 5 * 2**30:
        raise ValueError('Требуется самостоятельный снимок QEMU размером 5 ГиБ')
    cpus, gib = resources
    facts.update(requested_vcpus=cpus, requested_memory_bytes=gib * 2**30, serial=serial)
    process = subprocess.Popen([
        'qemu-system-x86_64', '-accel', 'kvm' if facts['kvm_mode'] else 'tcg',
        '-cpu', 'host' if facts['kvm_mode'] else 'max',
        '-m', str(gib * 1024), '-smp', str(cpus), '-display', 'none', '-monitor', 'none',
        '-serial', 'file:console', '-qmp', 'unix:qmp,server=on,wait=off',
        '-drive', 'file=root.qcow2,if=none,id=root,format=qcow2',
        '-device', 'virtio-blk-pci,drive=root,serial=' + serial,
        '-cdrom', 'seed.iso', '-netdev', 'user,id=mgmt,restrict=on,hostfwd=tcp:127.0.0.1:0-:22',
        '-device', 'virtio-net-pci,netdev=mgmt'], cwd=directory, stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=stack.enter_context((directory / 'stderr').open('wb')))
    stack.callback(stop, process, facts)
    facts.update(pid=process.pid, serial=serial)
    return process, directory


def _inspect_kept_guest(process, directory, facts, state_guest):
    deadline = time.monotonic() + 300
    while not (directory / 'qmp').exists():
        if process.poll() is not None or time.monotonic() >= deadline:
            raise ValueError('QEMU не запустил QMP для снимка')
        time.sleep(0.1)
    facts['kvm'] = query(directory, 'query-kvm')['enabled']
    facts['vcpus'] = len(query(directory, 'query-cpus-fast'))
    facts['memory_bytes'] = query(directory, 'query-memory-size-summary')['base-memory']
    block, = [item['inserted'] for item in query(directory, 'query-block') if item['device'] == 'root']
    disk = directory / block['file']
    if (not disk.samefile(directory / 'root.qcow2') or block['ro'] or block['backing_file_depth'] != 0
            or facts['vcpus'] != facts['requested_vcpus'] or facts['memory_bytes'] != facts['requested_memory_bytes']):
        raise ValueError('QMP не подтвердил диск или ресурсы снимка')
    network = query(directory, 'human-monitor-command', {'command-line': 'info usernet'})
    forwarding = re.search(r'HOST_FORWARD\]\s+\d+\s+127\.0\.0\.1\s+(\d+)', network)
    if not forwarding:
        raise ValueError('QMP не подтвердил проброс SSH для снимка')
    hosts = directory / 'known_hosts'
    entries = [line.split() for line in hosts.read_text(encoding='utf-8').splitlines()
               if line.strip() and not line.lstrip().startswith('#')]
    keys = [entry for entry in entries if len(entry) >= 3 and entry[1].startswith(('ssh-', 'ecdsa-', 'sk-'))]
    if not keys:
        raise ValueError('Нет ключа хоста восстановленного снимка')
    port = int(forwarding[1])
    hosts.write_text(f'[127.0.0.1]:{port} {keys[0][1]} {keys[0][2]}\n', encoding='utf-8')
    os.chmod(hosts, 0o600)
    operator = Operator(directory.name, '127.0.0.1', directory / 'identity', hosts, port)
    facts['login'] = {'authenticated': False}
    while time.monotonic() < deadline and process.poll() is None:
        try:
            facts['login'] = operator.login()
        except (OSError, subprocess.SubprocessError):
            facts['login'] = {'authenticated': False, 'waiting': True}
            time.sleep(2)
            continue
        if facts['login']['authenticated']:
            break
        time.sleep(2)
    if not facts['login']['authenticated']:
        raise ValueError('Вход в восстановленный снимок не подтверждён')
    installed = ('test -s /opt/gowave/gowave.db' if directory.name == 'panel' else
                 'test -x /opt/gowave-node/gowave-node && test -f /etc/systemd/system/gowave-node.service')
    probe = operator.run('set -eu; uname -r; cat /proc/sys/kernel/random/boot_id; lsblk -dnro SERIAL /dev/vda; '
                         f'if {installed}; then echo installed; '
                         'elif test -e /opt/gowave || test -e /opt/gowave-node; then echo partial; '
                         'else echo clean; fi', timeout=30)
    probe.check_returncode()
    kernel, boot, serial, product_state = probe.stdout.decode().splitlines()
    if not re.fullmatch(r'[a-zA-Z0-9._+-]{1,128}', kernel) or state_guest.get('kernel') not in (None, kernel):
        raise ValueError('Не подтверждено ядро снимка')
    facts['kernel'] = kernel
    if serial != state_guest.get('disk_serial') or product_state not in ('installed', 'partial', 'clean'):
        raise ValueError('Не подтверждены диск и состояние снимка')
    facts.update(boot_id=str(uuid.UUID(boot)), disk_serial=serial, product_state=product_state, reused=True)
    if state_guest.get('boot_id') and facts['boot_id'] == state_guest['boot_id']:
        raise ValueError('Снимок QEMU не выполнил новую загрузку')
    return operator


def _list_kept(workspace):
    import re
    base = _kept_root(workspace)
    if not base.exists():
        return []
    if not base.is_dir() or not _private_snapshot_path(base):
        raise ValueError('Каталог снимков QEMU открыт другим')
    rows = []
    for entry in sorted(base.iterdir()):
        if not re.fullmatch(r'[0-9a-f]{16}', entry.name) or not entry.is_dir() or not _private_snapshot_path(entry):
            continue
        state_path = entry / 'state.json'
        if not state_path.is_file() or not _private_snapshot_path(state_path):
            continue
        try:
            state = json.loads(state_path.read_text(encoding='utf-8'))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        if (not isinstance(state, dict) or state.get('schema') != 'gowave-qemu-kept/v1'
                or state.get('id') != entry.name or not isinstance(state.get('expires_at'), (int, float))):
            continue
        rows.append({'id': entry.name, 'distribution': state.get('distribution'),
                     'owner': state.get('owner'), 'created_at': state.get('created_at'),
                     'expires_at': state.get('expires_at')})
    return rows


def _delete_kept(workspace, ident):
    import re
    import shutil
    base = _kept_root(workspace)
    if not base.is_dir() or base.is_symlink():
        raise ValueError('Снимок QEMU не найден')
    if not isinstance(ident, str) or not re.fullmatch(r'[0-9a-f]{16}', ident):
        raise ValueError('Недопустимый ID снимка QEMU')
    target = base / ident
    if (target.is_symlink() or not target.is_dir() or target.resolve().parent != base.resolve()
            or base.stat().st_mode & 0o077 or base.stat().st_uid != os.geteuid()
            or target.stat().st_uid != os.geteuid()):
        raise ValueError('Снимок QEMU не найден')
    shutil.rmtree(target)
    return {'deleted': ident}


def _prune_kept(workspace, now=None):
    import shutil
    current = time.time() if now is None else now
    removed = []
    kept = []
    for row in _list_kept(workspace):
        if float(row.get('expires_at') or 0) <= current:
            _delete_kept(workspace, row['id'])
            removed.append(row['id'])
        else:
            kept.append({'id': row['id'], 'expires_at': row['expires_at']})
    return {'removed': removed, 'kept': kept}


RESOURCE_MODES = {'1/1': (1, 1), '1/2': (1, 2), '2/3': (2, 3)}


def resource_mode(profile):
    mode = os.environ.get('GOWAVE_QEMU_RESOURCES', '1/1')
    if mode not in RESOURCE_MODES or (mode != '1/1' and profile != 'diagnostic'):
        raise ValueError('Недопустимый режим ресурсов QEMU для профиля')
    return mode


def _sample_guest(operator, initial):
    directory = operator.identity.parent
    block, = [item['inserted'] for item in query(directory, 'query-block') if item['device'] == 'root']
    disk = directory / block['file']
    result = operator.run('''set -eu
export LC_ALL=C
cat /proc/sys/kernel/random/boot_id
lsblk -dnro SERIAL /dev/vda
lsblk -bdnro SIZE /dev/vda
getconf _NPROCESSORS_ONLN
getconf PAGESIZE
date +%s%N
awk '/^cpu / {printf "%.0f %s\\n", $2+$3+$4+$6+$7+$8, $5}' /proc/stat
awk '/^(MemTotal|MemAvailable|SwapTotal):/ {print $2}' /proc/meminfo
awk '/^(pswpin|pswpout|oom_kill) / {print $2}' /proc/vmstat
df -B1 --output=avail / | tail -1
''')
    result.check_returncode()
    boot, serial, *values = result.stdout.decode().split()
    if serial != initial['disk_serial']:
        raise ValueError('Изменился серийный номер диска ВМ')
    keys = ('root_disk_bytes', 'guest_cpus', 'page_bytes', 'guest_time_ns', 'busy_ticks', 'idle_ticks',
            'guest_memory_kib', 'available_kib', 'swap_kib', 'swap_in_pages', 'swap_out_pages',
            'oom_kills', 'free_disk_bytes')
    sample = dict(zip(keys, map(int, values), strict=True))
    sample.update(boot_id=str(uuid.UUID(boot)), disk_serial=serial, disk_inode=disk.stat().st_ino,
                  kvm=query(directory, 'query-kvm')['enabled'], vcpus=len(query(directory, 'query-cpus-fast')),
                  memory_bytes=query(directory, 'query-memory-size-summary')['base-memory'],
                  overlay_bytes=disk.stat().st_blocks * 512)
    process = Path('/proc') / str(initial['pid'])
    sample['host_cpu_ticks'] = sum(map(int, (process / 'stat').read_text().rsplit(')', 1)[1].split()[11:13]))
    sample['host_peak_rss_kib'] = int(next(line.split()[1] for line in (process / 'status').read_text().splitlines()
                                          if line.startswith('VmHWM:')))
    return sample


@contextmanager
def measure_phase(state, operators, phase, step_id):
    """Замеры на границах фазы; при отказе не заменять первичную ошибку ошибкой SSH."""
    samples = state['resource_observations']
    initial = {row['role']: row for row in samples if row['phase'] == 'before-install'}

    def capture(edge):
        for name, operator in operators.items():
            role = 'aio' if name == 'panel' and 'aio' in initial else name
            guest = state['guests'][name]
            row = {'installation_id': initial[role]['installation_id'], 'role': role,
                   'phase': phase, 'edge': edge, 'step_id': step_id}
            samples.append(row)
            row.update(_sample_guest(operator, guest))
            if (any(row[key] != initial[role][key] for key in ('vcpus', 'memory_bytes', 'guest_cpus',
                    'root_disk_bytes', 'disk_serial', 'disk_inode', 'kvm'))
                    or not row['memory_bytes'] // 1024 - 256 * 1024 <= row['guest_memory_kib'] <= row['memory_bytes'] // 1024):
                raise ValueError('Изменились ресурсы или диск гостя QEMU')

    capture('start')
    started = time.monotonic()
    try:
        yield
    finally:
        state.setdefault('phase_seconds', {})[phase] = round(time.monotonic() - started, 3)
    capture('end')


def preflight(cell, owner, journey=None):
    started = time.monotonic()
    facts = {'owner': owner, 'guests': {}}
    capability = {'fresh-target', 'ssh'}
    steps = cell['steps']
    network = journey is not None or any('distinct-egress' in step['capabilities'] for step in steps)
    supported = {'panel', 'local-node', 'remote-node-1'}
    single = not any('remote-node-1' in step['roles'] for step in steps)
    roles = ('panel',) if single else ('panel', 'remote-node-1')
    if any('remote-node-2' in step['roles'] for step in steps):
        supported.add('remote-node-2')
        roles += ('remote-node-2',)
    if any('remote-node-3' in step['roles'] for step in steps):
        supported.add('remote-node-3')
        roles += ('remote-node-3',)
    if {'panel', 'remote-node-1', 'remote-node-2', 'remote-node-3'} <= set(roles):
        capability.add('four-targets')
    inspect_cli = any('product-cli' in step['capabilities'] for step in steps)
    if inspect_cli and 'verified_archive' in cell:
        supported.add('operator')
        capability.add('product-cli')
    if network:
        capability.add('distinct-egress')
        supported.update(('client', 'receiver'))
    missing = {s['step_id']: 'Возможности ещё не подтверждены' for s in steps
               if set(s['capabilities']) - capability or set(s['roles']) - supported}
    accelerator = os.environ.get('GOWAVE_QEMU_ACCEL', 'kvm')
    def interrupted(signum, frame):
        for sig in handlers:
            signal.signal(sig, signal.SIG_IGN)
        facts['signal'] = signum
        raise InterruptedError(signum)
    handlers = {sig: signal.getsignal(sig) for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)}
    for sig in handlers:
        signal.signal(sig, interrupted)
    root = None
    workspace = None
    keep_hours = cell.get('keep_hours')
    reuse_id = cell.get('reuse')
    try:
        local = cell['identity_source'] == 'local' and not os.environ.get('CI') and not os.environ.get('GITHUB_ACTIONS')
        if accelerator not in ('kvm', 'tcg') or (accelerator != 'kvm' and not (local and cell['profile'] == 'diagnostic')):
            raise ValueError('Для ПСИ требуется KVM')
        if reuse_id is not None and (not local or cell['profile'] != 'diagnostic' or keep_hours is not None):
            raise ValueError('Снимок QEMU доступен только для местной диагностики без продления срока')
        if keep_hours is not None:
            import math
            if (cell['identity_source'] != 'local' or os.environ.get('CI') or os.environ.get('GITHUB_ACTIONS')
                    or not isinstance(keep_hours, (int, float)) or not math.isfinite(keep_hours) or keep_hours <= 0):
                raise ValueError('Снимок QEMU допустим только при местной диагностике с явным сроком')
        if reuse_id is not None and journey is not None:
            raise ValueError('Повторное состояние QEMU не засчитывается как свежий прогон')
        if reuse_id is not None and network:
            raise ValueError('Повтор снимка QEMU допустим без сетевого контура')
        mode = resource_mode(cell['profile'])
        if mode != cell.get('resource_mode', mode):
            raise ValueError('Ресурсы QEMU расходятся с планом')
        resources = RESOURCE_MODES[mode]
        facts['resource_mode'] = mode
        workspace = Path('artifacts').resolve()
        workspace.mkdir(mode=0o700, exist_ok=True)
        import shutil
        available = next(int(line.split()[1]) * 1024 for line in Path('/proc/meminfo').read_text().splitlines()
                         if line.startswith('MemAvailable:'))
        budget = facts['host_budget'] = {
            'cpus': sorted(os.sched_getaffinity(0)), 'available_bytes': available,
            'disk_free_bytes': shutil.disk_usage(workspace).free,
            'required_memory_bytes': (len(roles) * resources[1] + 2) * 2**30 + len(roles) * 256 * 2**20,
            'required_disk_bytes': (4 + 5 * len(roles) * (2 if keep_hours else 1)) * 2**30,
        }
        if (len(budget['cpus']) < 2 or available < budget['required_memory_bytes']
                or budget['disk_free_bytes'] < budget['required_disk_bytes']):
            raise ValueError('Недостаточно ресурсов для пары ВМ и резерва хоста')
        budget['reserved_cpus'] = budget['cpus'][:1]
        budget['guest_cpus'] = budget['cpus'][1:]
        root = Path(tempfile.mkdtemp(prefix='gw-', dir=workspace))
        stack = ExitStack()
        with stack:
            if (reuse_id or keep_hours) and len(roles) != 2:
                raise ValueError('Диагностический снимок доступен только для пары ВМ')
            services = None
            operators = {}
            guests = []
            try:
                if reuse_id is not None:
                    snapshot, saved = _load_kept(workspace, reuse_id, cell['distribution'])
                    facts['reused_from'] = reuse_id
                    facts['reused'] = True
                    facts['kept_created_at'] = saved.get('created_at')
                    facts['kept_expires_at'] = saved.get('expires_at')
                    for role in roles:
                        data = facts['guests'].setdefault(role, {})
                        _copy_kept_guest(snapshot, saved, role, root)
                        data['kvm_mode'] = accelerator == 'kvm'
                        with guest_cpu_set(budget['guest_cpus']):
                            guests.append(_launch_kept(stack, root, saved, role, data, resources))
                    for role, guest in zip(roles, guests, strict=True):
                        data = facts['guests'][role]
                        operators[role] = _inspect_kept_guest(*guest, data, saved['guests'][role])
                        if data['kvm'] != (accelerator == 'kvm'):
                            raise ValueError('Не совпадает ускорение восстановленного гостя')
                    for step in steps:
                        if 'fresh-target' in step['capabilities']:
                            missing[step['step_id']] = 'Снимок не является свежей установкой'
                else:
                    base = image(cell['distribution'], root, facts)
                    if network:
                        from .qemu_network import start
                        services = start(stack, root, cell, facts)
                    for role in roles:
                        data = facts['guests'].setdefault(role, {})
                        with guest_cpu_set(budget['guest_cpus']):
                            guests.append(launch(stack, root, base, accelerator, role, data, resources, services))
                    for role, guest in zip(roles, guests, strict=True):
                        data = facts['guests'][role]
                        operators[role] = inspect_guest(*guest, data)
                        if data['distribution'] != cell['distribution'] or data['kvm'] != (accelerator == 'kvm'):
                            raise ValueError('Не совпадает ОС или ускорение')
                    for key in ('boot_id', 'disk_serial', 'host_fingerprint', 'disk_inode'):
                        if len({item[key] for item in facts['guests'].values()}) != len(roles):
                            raise ValueError('Повтор идентичности гостя: ' + key)
                for data in facts['guests'].values():
                    data['host_cpus'] = sorted(os.sched_getaffinity(data['pid']))
                    if data['host_cpus'] != budget['guest_cpus']:
                        raise ValueError('Нарушен резерв CPU хоста')
                if inspect_cli and 'verified_archive' in cell:
                    facts['cli'] = {role: operator.inspect_cli(cell['verified_archive'], cell['delivery'])
                                    for role, operator in operators.items()}
                    if not all(item['verified'] for item in facts['cli'].values()):
                        missing.update({step['step_id']: 'Не подтверждено: product-cli' for step in steps
                                        if 'product-cli' in step['capabilities']})
                if services:
                    services.measure(operators, facts)
                if journey is not None and not missing:
                    # Только машины исполнения: предварительный осмотр использует другие диски.
                    installation, = cell['installations']
                    samples = facts.setdefault('resource_observations', [])
                    for guest, data in facts['guests'].items():
                        role = 'aio' if guest == 'panel' and 'aio' in installation['roles'] else guest
                        if role not in installation['roles']:
                            raise ValueError('Гость пилота отсутствует в плане установки')
                        samples.append({'installation_id': installation['installation_id'], 'role': role,
                                        'phase': 'before-install', 'step_id': installation['step_id'],
                                        'evidence': f'pair-state.json#/facts/guests/{guest}',
                                        'root_disk_bytes': data['disk_bytes'],
                                        **{key: data[key] for key in ('vcpus', 'memory_bytes', 'guest_cpus',
                                              'guest_memory_kib', 'active_swap_devices', 'boot_id', 'disk_serial',
                                              'disk_inode', 'kvm')}})
                    with measure_phase(facts, operators, 'journey', steps[-1]['step_id']):
                        journey(services, operators, facts)
            finally:
                for sig in handlers:
                    signal.signal(sig, lambda number, frame: facts.setdefault('signal', number))
                if keep_hours is not None and keep_hours > 0:
                    _shutdown_for_snapshot(guests, operators)
    except Exception as error:
        trace = error.__traceback__
        facts['failure_path'] = []
        while trace:
            code = trace.tb_frame.f_code
            facts['failure_path'].append(f'{Path(code.co_filename).name}:{code.co_name}:{trace.tb_lineno}')
            trace = trace.tb_next
        public = ('Для ПСИ требуется KVM', 'Неверная сумма облачного образа',
                  'Недостаточно ресурсов для пары ВМ и резерва хоста', 'Срок хранения снимка QEMU истёк',
                  'Повтор снимка QEMU допустим без сетевого контура', 'Нарушен резерв CPU хоста')
        facts['reason'] = str(error) if isinstance(error, ValueError) and str(error) in public else type(error).__name__
        missing = {step['step_id']: facts['reason'] for step in steps}
    finally:
        try:
            if root is not None and root.exists():
                try:
                    if keep_hours is not None and keep_hours > 0:
                        facts['kept'] = _keep_snapshot(root, facts, cell, workspace)
                except Exception as error:
                    facts['keep_error'] = type(error).__name__
                    if not missing:
                        missing = {step['step_id']: 'Не удалось сохранить снимок QEMU' for step in steps}
                finally:
                    shutil.rmtree(root, ignore_errors=True)
        finally:
            for sig, previous in handlers.items():
                signal.signal(sig, previous)
    if 'signal' in facts and not missing:
        facts['reason'] = 'InterruptedError'
        missing = {step['step_id']: facts['reason'] for step in steps}
    clean = (not root or not root.exists()) and all('exit' in data for data in facts['guests'].values() if 'pid' in data)
    if 'network_owner' in facts:
        clean = clean and 'leftovers' in facts and not any(facts['leftovers'].values())
        clean = clean and not any((Path('/sys/class/net') / link['tap']).exists()
                                  for data in facts['guests'].values() for link in data.get('links', []))
    facts['total_seconds'] = round(time.monotonic() - started, 3)
    return {'facts': facts, 'missing': missing, 'cleanup': 'PASS' if clean else 'TEARDOWN_FAILED'}


if __name__ == '__main__':
    import argparse
    import sys
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify-seed', type=Path, metavar='ISO')
    parser.add_argument('--serial')
    parser.add_argument('--qmp-dir', type=Path)
    parser.add_argument('--qmp-method')
    parser.add_argument('--list-kept', action='store_true')
    parser.add_argument('--delete-kept', metavar='ID')
    parser.add_argument('--prune-kept', action='store_true')
    arguments = parser.parse_args()
    workspace = Path('artifacts').resolve()
    if arguments.list_kept:
        try:
            rows = _list_kept(workspace)
        except ValueError as error:
            print(f'снимки QEMU: {error}', file=sys.stderr)
            raise SystemExit(1)
        print(json.dumps(rows, ensure_ascii=False, sort_keys=True))
    elif arguments.delete_kept:
        try:
            print(json.dumps(_delete_kept(workspace, arguments.delete_kept), sort_keys=True))
        except ValueError as error:
            print(f'снимки QEMU: {error}', file=sys.stderr)
            raise SystemExit(1)
    elif arguments.prune_kept:
        try:
            print(json.dumps(_prune_kept(workspace), sort_keys=True))
        except ValueError as error:
            print(f'снимки QEMU: {error}', file=sys.stderr)
            raise SystemExit(1)
    elif arguments.verify_seed:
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
