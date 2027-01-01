"""Выборка аргументов на ноде через отдельный закреплённый сеанс оператора."""
from contextlib import contextmanager
import hashlib
import json
import selectors
import shlex
import subprocess


_OBSERVER = '''
import hashlib, json, select, sys
from pathlib import Path
size, digest = sys.stdin.readline().split()
size = int(size)
samples = processes = shells = 0
found = False
print('ready', flush=True)
while not select.select([sys.stdin], [], [], 0.1)[0]:
    samples += 1
    for path in Path('/proc').glob('[0-9]*/cmdline'):
        try:
            data = path.read_bytes()
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
        if not data:
            continue
        processes += 1
        argv = data.rstrip(b'\\0').split(b'\\0')
        if argv[0].endswith(b'bash') and b'-s' in argv:
            shells += 1
        for arg in argv:
            if len(arg) >= size:
                for part in arg.replace(b'=', b' ', 1).split() + [arg]:
                    if len(part) == size and hashlib.sha256(part).hexdigest() == digest:
                        found = True
print(json.dumps(dict(samples=samples, processes=processes, shells=shells, secret_found=found)))
'''


@contextmanager
def observe(remote, secret, facts):
    value = secret.encode()
    with subprocess.Popen([*remote.command(), 'python3 -c ' + shlex.quote(_OBSERVER)],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        try:
            process.stdin.write(f'{len(value)} {hashlib.sha256(value).hexdigest()}\n'.encode())
            process.stdin.flush()
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                if not selector.select(15) or process.stdout.readline() != b'ready\n':
                    raise RuntimeError('Не начато наблюдение на ноде')
            yield
            output, _ = process.communicate(b'stop\n', timeout=15)
            if process.returncode:
                raise RuntimeError('Прервано наблюдение на ноде')
            facts.update(json.loads(output))
            if facts['secret_found']:
                raise AssertionError('Секрет в аргументах процесса ноды')
            if not facts['shells']:
                raise RuntimeError('В выборке нет исполнения переданного сценария')
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
