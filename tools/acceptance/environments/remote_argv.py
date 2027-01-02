"""Выборка аргументов на ноде через отдельный закреплённый сеанс оператора."""
from contextlib import contextmanager
import json
import selectors
import shlex
import subprocess


_OBSERVER = r'''set -Eeuo pipefail
set +x
trap 'unset needle arg args' EXIT HUP INT TERM
IFS= read -r needle
size=${#needle}
(( size > 0 )) || exit 1
samples=0 processes=0 shells=0 found=false
printf 'ready\n'
while true; do
    if read -rt 0.1 stop; then break; else rc=$?; fi
    (( rc > 128 )) || exit 1
    (( ++samples ))
    for path in /proc/[0-9]*/cmdline; do
        mapfile -d '' -t args 2>/dev/null < "$path" || continue
        (( ${#args[@]} )) || continue
        (( ++processes ))
        if [[ ${args[0]##*/} == bash && ${args[1]:-} == -s ]]; then (( ++shells )); fi
        for arg in "${args[@]}"; do
            (( ${#arg} >= size )) || continue
            if [[ "$arg" == *"$needle"* ]]; then found=true; fi
        done
    done
done
printf '{"samples":%d,"processes":%d,"shells":%d,"secret_found":%s}\n' "$samples" "$processes" "$shells" "$found"
'''


def _observer_state(process, errors):
    text = errors.decode('utf-8', errors='replace')
    markers = ('Permission denied', 'Host key verification failed', 'Connection refused',
               'Connection reset', 'Connection closed', 'timed out', 'No route to host',
               'kex_exchange_identification', 'Could not resolve hostname')
    return {'exit': process.returncode, 'stderr_bytes': len(errors),
            'markers': [marker for marker in markers if marker in text]}


@contextmanager
def observe(remote, secret, facts):
    value = secret.encode()
    facts['observer'] = {}
    with subprocess.Popen([*remote.command(), 'bash -c ' + shlex.quote(_OBSERVER)],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
        errors = b''
        try:
            process.stdin.write(value + b'\n')
            process.stdin.flush()
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                if not selector.select(15) or process.stdout.readline() != b'ready\n':
                    raise RuntimeError('Не начато наблюдение на ноде')
            yield
            output, errors = process.communicate(b'stop\n', timeout=15)
            facts['observer'] = _observer_state(process, errors)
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
            try:
                _, remaining = process.communicate(timeout=5)
            except Exception:
                remaining = b''
            if not facts.get('observer'):
                facts['observer'] = _observer_state(process, errors or remaining)
