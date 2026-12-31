"""Снимок ресурсов сеанса и ограничения тяжёлых запусков."""

import os
import re
from pathlib import Path

from .events import Decision, Event
from .state import caller, session


def podman_store():
    config = Path('/etc/containers/storage.conf')
    if config.is_file():
        match = re.search(r'''(?m)^\s*graphroot\s*=\s*["'](/[^"']+)["']''', config.read_text())
        if match:
            return Path(match[1])
    return Path('/var/lib/containers') if Path('/var/lib/containers').exists() else Path('/var')


def mounts():
    result = {}
    for line in Path('/proc/mounts').read_text().splitlines():
        _, mount, kind, *_ = line.split()
        result[Path(re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), mount))] = kind
    return result


def disk(path, filesystems):
    path = path.resolve()
    mount = next(p for p in (path, *path.parents) if p in filesystems)
    while True:
        try:
            stats = os.statvfs(path)
            break
        except (FileNotFoundError, PermissionError, NotADirectoryError):
            if path == path.parent:
                raise
            path = path.parent
    return {'mount': str(mount), 'type': filesystems[mount], 'freeGiB': stats.f_bavail * stats.f_frsize / 2**30}


def belongs_to_session(pid, start, callers):
    # Ближайший зарегистрированный клиент определяет принадлежность, в том числе
    # при вложенном запуске. Пропущенное звено или смена PID не доказывают связь.
    seen = set()
    while pid not in seen and pid not in ('0', '1'):
        seen.add(pid)
        try:
            fields = Path(f'/proc/{pid}/stat').read_text(errors='replace').rsplit(')', 1)[1].split()
            if start and fields[19] != start:
                break
            if (pid, fields[19]) in callers:
                return callers[pid, fields[19]]
            pid, start = fields[1], None
        except (OSError, IndexError):
            break
    return False


def processes(root, *, callers=None):
    runners = {}
    executables = {}
    zombies = 0
    for proc in Path('/proc').glob('[0-9]*'):
        try:
            fields = (proc / 'stat').read_text(errors='replace').rsplit(')', 1)[1].split()
            if fields[0] == 'Z':
                if callers is None or (belongs_to_session(proc.name, fields[19], callers) and
                                       (Path('/proc') / fields[1] / 'cwd').readlink().is_relative_to(root)):
                    zombies += 1
                continue
            args = (proc / 'cmdline').read_bytes().decode(errors='replace').split('\0')
            exe = Path(args[0]).name
            if exe.startswith('python'):
                name = next((Path(arg).name.removesuffix('.py').removeprefix('tools.') for arg in args[1:4]
                             if re.fullmatch(r'(?:.*/|tools\.)?run_(?:podman_e2e|acceptance)(?:\.py)?', arg)), None)
                if 'tools.acceptance.environments.qemu_capacity' in args[1:4]:
                    name = 'qemu_capacity'
                if not name or '-c' in args[1:3]:
                    continue
            elif exe.startswith('qemu-system-'):
                # Не копировать произвольное содержимое argv[0] в состояние и отчёт.
                name = 'qemu-system-*'
            elif exe == 'ssh-agent':
                name = 'ssh-agent'
            else:
                continue
            if callers is not None and not belongs_to_session(proc.name, fields[19], callers):
                continue
            own = proc.stat().st_uid == os.getuid()
            local = any(a.startswith(str(root) + '/') for a in args)
            try:
                local |= (proc / 'cwd').readlink().is_relative_to(root)
            except OSError:
                pass
            executables[proc.name] = exe if exe.startswith('qemu-system-') else name
            runners[proc.name] = {'parent': fields[1], 'start': fields[19], 'name': name,
                                  'own': own, 'local': local, 'matrix': matrix(args)}
        except (OSError, IndexError):
            continue
    roots = {pid: row for pid, row in runners.items()
             if executables.get(row['parent']) != executables[pid]}
    return roots, zombies


def matrix(args):
    return '--all-distributions' in args or '--profile=release' in args or any(
        a == '--profile' and b == 'release' for a, b in zip(args, args[1:]))


def temporary():
    entries = []
    for entry in Path('/tmp').iterdir():
        if entry.name.startswith(('gowave-', 'podman-e2e-', 'cold-boot-')):
            try:
                if entry.lstat().st_uid == os.getuid():
                    entries.append(entry.name)
            except FileNotFoundError:
                pass
    return sorted(entries)


def resources(root):
    mem = {k: int(v) for k, v in re.findall(r'^(\w+):\s+(\d+)', Path('/proc/meminfo').read_text(), re.M)}
    fs = mounts()
    roots, zombies = processes(root)
    return {'memAvailableGiB': mem['MemAvailable'] / 2**20, 'swapFreeMiB': mem['SwapFree'] / 1024,
            'swapTotalMiB': mem['SwapTotal'] / 1024, 'tmp': disk(Path('/tmp'), fs),
            'cwd': disk(root, fs), 'podman': disk(podman_store(), fs), 'processes': roots,
            'zombies': zombies, 'temporary': temporary()}


def start(event: Event, policy: dict) -> Decision:
    with session(event) as state:
        owner = caller()
        if event.resume and 'baseline' in state and state.get('caller') == owner:
            return Decision('pass')
        callers = {tuple(owner): True} if owner else {}
        local_zombies = processes(event.root, callers=callers)[1]
        if event.resume and 'baseline' in state:
            state.update(caller=owner, localZombies=local_zombies, callerRan=False)
            return Decision('pass')
        base = resources(event.root)
        state.clear()
        state.update(baseline=base, commandsRun=False, dirtyFiles=[], lastAuditedSignatures={},
                     caller=owner, localZombies=local_zombies, callerRan=False)
    if base['memAvailableGiB'] < policy['minMemAvailableGiB'] or any(
            base[key]['freeGiB'] < policy['minDiskFreeGiB'] for key in ('cwd', 'podman', 'tmp')):
        return Decision('notify', 'Недостаточно ресурсов: ' + measurements(base))
    return Decision('pass')


def measurements(data):
    return (f"Podman {data['podman']['freeGiB']:.2f} GiB, cwd {data['cwd']['freeGiB']:.2f} GiB, "
            f"/tmp {data['tmp']['freeGiB']:.2f} GiB, RAM {data['memAvailableGiB']:.2f} GiB, "
            f"swap {data['swapFreeMiB']:.1f} MiB, Z={data['zombies']}")


def heavy(exe, args):
    if exe == 'podman' and 'run' in args:
        # После имени образа --help относится к приложению; -h у run задаёт имя хоста.
        index = args.index('run')
        if {'-h', '--help'}.intersection(args[:index]):
            return False
        options = iter(args[index + 1:])
        for arg in options:
            if arg == '--help':
                return False
            if arg == '--' or not arg.startswith('-'):
                break
            if arg in ('-h', '--hostname', '-v', '--volume', '--name', '-e', '--env', '-p', '--publish',
                       '--network', '--user', '-u', '--entrypoint', '--mount', '-w', '--workdir'):
                next(options, None)
        return True
    if '--help' in args or '-h' in args:
        return False
    if exe.startswith('python') and args:
        exe = Path(next((a for a in args if not a.startswith('-')), '')).name
    if exe == 'bash' and args:
        exe = Path(args[0]).name
    name = exe.removesuffix('.py').removeprefix('tools.')
    if name == 'run_acceptance' and '--plan' in args:
        return False
    return (name in ('run_podman_e2e', 'run_acceptance', 'run_live_vps', 'cold_boot.sh',
                     'acceptance.environments.qemu_capacity') or
            exe.startswith('qemu-system-') or (exe == 'podman' and bool({'build', 'run'}.intersection(args))))


def outputs(args, env):
    if env.get('TMPDIR'):
        yield env['TMPDIR']
    for i, arg in enumerate(args):
        if arg.split('=')[0] in ('--output', '--output-dir', '--artifact-root', '--work-dir', '--image', '--disk'):
            if '=' in arg:
                yield arg.split('=', 1)[1]
            elif i+1 < len(args):
                yield args[i+1]
        for part in arg.split(','):
            if part.endswith(('.img', '.qcow2')):
                yield part.split('=', 1)[-1]


def resource_rule(root, args, env, policy, baseline_zombies, callers):
    now = resources(root)
    now['zombies'] = processes(root, callers=callers)[1]
    details = measurements(now)
    runners = [p for p in now['processes'].values() if p['name'].startswith('run_') or p['name'] == 'qemu_capacity']
    if len(runners) >= policy['maxPodmanRootRunners'] or (matrix(args) and any(p['matrix'] for p in runners)):
        return 'deny', f'Занят пул или уже идёт матрица Podman: {len(runners)}; {details}'
    fs = mounts()
    for output in outputs(args, env):
        goal = disk(root / output, fs)
        if goal['type'] == 'tmpfs' and now['cwd']['type'] != 'tmpfs':
            return 'deny', f'Тяжёлые данные на tmpfs; {details}'
        if goal['freeGiB'] < policy['minDiskFreeGiB']:
            return 'deny', f"На целевом разделе осталось {goal['freeGiB']:.2f} GiB; {details}"
    if (now['memAvailableGiB'] < policy['minMemAvailableGiB'] or
            min(now['cwd']['freeGiB'], now['podman']['freeGiB']) < policy['minDiskFreeGiB']):
        return 'deny', 'Критический дефицит ресурсов: ' + details
    if (now['podman']['freeGiB'] < policy['warnPodmanFreeGiB'] or
            (now['swapTotalMiB'] and now['swapFreeMiB'] < policy['warnSwapFreeMiB']) or
            (baseline_zombies is not None and now['zombies'] > baseline_zombies)):
        return 'ask', 'Проверьте ресурсы: ' + details
    return None
