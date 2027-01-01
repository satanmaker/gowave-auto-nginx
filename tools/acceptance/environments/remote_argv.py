"""Выборка аргументов на ноде через отдельный закреплённый сеанс оператора."""
from contextlib import contextmanager
import hashlib
import json
import selectors
import shlex
import subprocess


_OBSERVER = r'''set -Eeuo pipefail
read -r size digest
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
            for part in "$arg" "${arg#*=}"; do
                (( ${#part} == size )) || continue
                actual=$(printf %s "$part" | sha256sum)
                if [[ ${actual%% *} == "$digest" ]]; then found=true; fi
            done
        done
    done
done
printf '{"samples":%d,"processes":%d,"shells":%d,"secret_found":%s}\n' "$samples" "$processes" "$shells" "$found"
'''


@contextmanager
def observe(remote, secret, facts):
    value = secret.encode()
    with subprocess.Popen([*remote.command(), 'bash -c ' + shlex.quote(_OBSERVER)],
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
