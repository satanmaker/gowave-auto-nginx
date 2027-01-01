"""Независимые входы оператора на цели с закреплёнными ключами хостов."""
from dataclasses import dataclass
from ipaddress import ip_address
from pathlib import Path
import selectors
import shlex
import subprocess


@dataclass(frozen=True)
class Operator:
    role: str
    address: str
    identity: Path
    known_hosts: Path
    port: int = 22
    transport: tuple[str, ...] = ()

    def command(self, terminal=False):
        return [*self.transport, 'ssh', '-F', '/dev/null', '-tt' if terminal else '-T', '-p', str(self.port),
                '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o', 'IdentityAgent=none',
                '-o', 'ControlMaster=no', '-o', 'ControlPath=none', '-o', 'ConnectTimeout=5',
                '-o', 'StrictHostKeyChecking=yes', '-o', 'GlobalKnownHostsFile=/dev/null',
                '-o', f'UserKnownHostsFile={self.known_hosts}', '-i', str(self.identity),
                'root@' + str(ip_address(self.address))]

    def run(self, script, *, payload=b'', terminal=False, timeout=30):
        if terminal and payload:
            raise ValueError('Передача данных через терминал запрещена')
        return subprocess.run([*self.command(terminal), script], input=payload, capture_output=True,
                              timeout=timeout)

    def dialog(self, script, prompts, timeout):
        from tools.podman_e2e.terminal_driver import run_dialog
        return run_dialog([*self.command(terminal=True), script], prompts,
                          overall_timeout_seconds=timeout, require_success=False)

    def upload(self, path, data):
        destination = shlex.quote(str(path))
        return self.run('set -eu; umask 077; dst=' + destination + '; '
                        'tmp=$(mktemp -- "$dst.XXXXXXXX"); trap \'rm -f -- "$tmp"\' EXIT; '
                        'cat > "$tmp"; sync "$tmp"; mv -T -- "$tmp" "$dst"; sync "$(dirname -- "$dst")"',
                        payload=data)

    def inspect_cli(self, archive, delivery):
        from hashlib import sha256
        import json
        import tarfile

        with tarfile.open(archive, 'r:gz') as package:
            manifest = package.extractfile('distribution.json').read()
            if sha256(manifest).hexdigest() != delivery['runtime_manifest_sha256']:
                raise ValueError('Манифест не совпадает с планом')
            entry, = (item for item in json.loads(manifest)['files'] if item['path'] == 'gowave-auto.sh')
            script = package.extractfile(entry['path']).read()
        digest = sha256(script).hexdigest()
        if digest != entry['sha256'] or not script:
            raise ValueError('Команда установки не совпадает с манифестом')
        result = self.run('set -eu; umask 077; cli=$(mktemp); trap \'rm -f -- "$cli"\' EXIT; '
                          'cat > "$cli"; bash -n "$cli"; sha256sum < "$cli"', payload=script)
        return {'sha256': digest, 'exit': result.returncode,
                'verified': result.returncode == 0 and result.stdout.split() == [digest.encode(), b'-']}

    def login(self):
        result = self.run('id -u; test -t 0 && test -t 1', terminal=True)
        return {'exit': result.returncode, 'authenticated': result.returncode == 0 and result.stdout.splitlines()[-1:] == [b'0'],
                'key_rejected': b'Permission denied' in result.stderr,
                'timeout': b'Connection timed out' in result.stderr}

    def observe_access(self, revoke, restore):
        before = self.login()
        if not before['authenticated']:
            return {'before': before, 'status': 'INCOMPLETE'}
        with subprocess.Popen([*self.command(), 'printf "ready\\n"; read -r line && printf "alive\\n"'],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as session:
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(session.stdout, selectors.EVENT_READ)
                    if not selector.select(10) or session.stdout.readline() != b'ready\n':
                        return {'before': before, 'status': 'INCOMPLETE'}
                try:
                    revoke()
                    denied = self.login()
                    reply, _ = session.communicate(b'continue\n', timeout=10)
                    alive = session.returncode == 0 and reply == b'alive\n'
                finally:
                    restore()
            finally:
                if session.poll() is None:
                    session.kill()
                    session.wait()
        after = self.login()
        passed = alive and denied['exit'] == 255 and denied['key_rejected'] and after['authenticated']
        return {'before': before, 'during': denied, 'old_session_alive': alive, 'after': after,
                'status': 'PASS' if passed else 'INCOMPLETE'}
