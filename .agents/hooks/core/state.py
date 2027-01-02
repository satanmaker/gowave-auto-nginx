"""Изолированное состояние сеанса с блокировкой на весь цикл изменения."""

import fcntl
import hashlib
import json
import os
import tempfile
from contextlib import contextmanager
from pathlib import Path

from .events import Event


def state_folder():
    return Path(tempfile.gettempdir()) / f'ag-hooks-state-{os.getuid()}'


def caller():
    pid = os.getppid()
    if pid > 1:
        try:
            fields = Path(f'/proc/{pid}/stat').read_bytes().rsplit(b')', 1)[1].split()
            return [str(pid), fields[19].decode()]
        except (OSError, IndexError, UnicodeError):
            pass
    return None


def session_callers(state):
    # При нескольких сессиях одного CLI происхождение его потомков неоднозначно.
    current = caller()
    if not current or state.get('caller') != current:
        return {}
    callers = {}
    for path in state_folder().glob('agent_hooks_*.json'):
        try:
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)) as stream:
                owner = json.load(stream).get('caller')
            if owner:
                key = tuple(owner)
                callers[key] = owner == current and key not in callers
        except (OSError, AttributeError, ValueError, TypeError):
            continue
    return callers if callers.get(tuple(current)) else {}


@contextmanager
def session(event: Event):
    folder = state_folder()
    folder.mkdir(mode=0o700, exist_ok=True)
    info = folder.lstat()
    if folder.is_symlink() or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise PermissionError('Небезопасный каталог состояния')
    parts = (os.fsencode(event.root.resolve()), event.client.encode(), event.session.encode())
    if any(b'\0' in part for part in parts):
        raise ValueError('Недопустимый идентификатор сеанса')
    key = hashlib.sha256(b'\0'.join(parts)).hexdigest()
    target = folder / f'agent_hooks_{key}.json'
    flags = os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(target.with_suffix('.lock'), flags | os.O_RDWR | os.O_CREAT, 0o600), 'r+') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            with os.fdopen(os.open(target, flags | os.O_RDONLY)) as stream:
                state = json.load(stream)
        except FileNotFoundError:
            state = {}
        if not isinstance(state, dict):
            raise ValueError('Некорректное состояние сеанса')
        before = json.dumps(state)
        if event.kind == 'before_command':
            # Политика выставляет commandsRun только для разрешённых команд.
            ran = state.pop('commandsRun', None)
            yield state
            if state.get('commandsRun') and state.get('caller') and state['caller'] == caller():
                state['callerRan'] = True
            if ran is not None:
                state.setdefault('commandsRun', ran)
        else:
            yield state
        if json.dumps(state) != before:
            with tempfile.NamedTemporaryFile(dir=folder, mode='w', delete=False) as tmp:
                try:
                    json.dump(state, tmp)
                    tmp.flush()
                    os.fsync(tmp.fileno())
                    os.replace(tmp.name, target)
                finally:
                    Path(tmp.name).unlink(missing_ok=True)
