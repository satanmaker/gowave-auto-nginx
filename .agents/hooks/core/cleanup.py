"""Аудиты перед завершением и сверка ресурсов с исходным снимком."""

import re
import subprocess
import sys
import time

from .events import Decision, Event
from .resources import processes, temporary
from .state import session, session_callers
from .validation import audits, changed_files


def leftovers(root, state):
    base = state.get('baseline')
    if not base or not state.get('commandsRun'):
        return
    callers = session_callers(state) if state.get('callerRan') else {}
    roots, zombies = processes(root, callers=callers) if callers else ({}, 0)
    for pid, row in roots.items():
        if base['processes'].get(pid, {}).get('start') == row['start']:
            continue
        if row['local'] and (row['name'] != 'ssh-agent' or row['own']):
            yield f"{row['name']} PID {pid}"
    initial = state.get('localZombies', 0)
    if zombies > initial:
        # Родитель может ещё забирать статус только что завершившегося процесса.
        time.sleep(0.2)
        _, zombies = processes(root, callers=callers)
        if zombies > initial:
            yield f'Z: {initial} → {zombies}'
    paths = state.get('tempPaths', [])
    if paths:
        patterns = [re.compile(re.sub(r'X{3,}', lambda m: '[a-zA-Z0-9]{%d}' % len(m[0]), re.escape(name)))
                    for name in paths]
        new = {name for name in set(temporary()).difference(base['temporary'])
               if any(pattern.fullmatch(name) for pattern in patterns)}
        if new:
            yield f'Новые записи /tmp ({len(new)}), проверьте владельца: ' + ', '.join(sorted(new)[:10])


AUDIT_TIMEOUTS = {'tools.mock_audit': 25}


def stop(event: Event) -> Decision:
    if event.retry:
        return Decision('pass')
    root = event.root
    with session(event) as state:
        files = changed_files(root, state)
    errors = []
    for module in audits(files):
        try:
            result = subprocess.run([sys.executable, '-B', '-m', module], cwd=root, capture_output=True,
                                    timeout=AUDIT_TIMEOUTS.get(module, 9))
            if result.returncode:
                errors.append(f'{module}: код {result.returncode}')
        except subprocess.TimeoutExpired:
            errors.append(f'{module}: превышено время')
        except OSError:
            errors.append(f'{module}: не удалось запустить')
    if not event.busy:
        errors.extend(leftovers(root, state))
    return Decision('hold', '; '.join(errors)) if errors else Decision('pass')
