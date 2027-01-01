"""Ротация ключа на первой ноде с подтверждением по ранее проверенному соединению."""
from tools.podman_e2e.multi_node import SSH_ROTATION_TX_ID
from ..preparation import write_text


def rotate(product, facts):
    host = product.require_node()
    remote = host.remote
    path = '/root/.ssh/known_hosts'
    transaction = '/var/lib/gowave-auto-nginx/recovery/' + SSH_ROTATION_TX_ID
    marker = transaction + '/sentinel'
    remote.run(f'set -Eeuo pipefail; umask 077; test ! -e {transaction}; mkdir -p {transaction}; touch {marker}').check_returncode()
    original = host.operator.run('cat ' + path)
    original.check_returncode()
    entries = original.stdout.decode().splitlines()
    address = host.plan.node_ip
    old, = [line.split()[1:3] for line in entries if line.split()[:1] == [address]]
    other = host.remote2.run('cat /etc/ssh/ssh_host_ed25519_key.pub')
    other.check_returncode()
    foreign = other.stdout.decode().split()[:2]
    if foreign == old or foreign[:1] != ['ssh-ed25519']:
        raise ValueError('Не подтверждён независимый ключ второй ноды')

    def pin(key):
        rows = [' '.join([address, *key]) if line.split()[:1] == [address] else line for line in entries]
        host.operator.upload(path, ('\n'.join(rows) + '\n').encode()).check_returncode()

    def attempt(stage, accepted):
        result = product.remote_finalize(path, SSH_ROTATION_TX_ID)
        status = remote.run(f'test -f {marker}')
        text = result.stdout + result.stderr
        sample = facts[stage] = {'exit': result.returncode, 'marker_exit': status.returncode,
                                 'verification_failed': 'Host key verification failed' in text,
                                 'finalized': 'Node ACME recovery snapshot finalized.' in text}
        if accepted:
            if result.returncode or not sample['finalized'] or status.returncode != 1:
                raise AssertionError('После закрепления ключа операция не завершилась на ноде')
        elif not result.returncode or not sample['verification_failed'] or sample['finalized'] or status.returncode:
            raise AssertionError('Не подтверждён отказ по ключу до изменения ноды')

    try:
        pin(foreign)
        attempt('foreign', False)
    finally:
        host.operator.upload(path, original.stdout).check_returncode()
    keyfile = '/etc/ssh/ssh_host_ed25519_key'
    result = remote.run(f"set -Eeuo pipefail; umask 077; ssh-keygen -q -t ed25519 -N '' -f {keyfile}.next; "
                        f'mv -T {keyfile}.next {keyfile}; mv -T {keyfile}.next.pub {keyfile}.pub; '
                        f'sync /etc/ssh; sshd -t; systemctl reload ssh.service; cat {keyfile}.pub')
    result.check_returncode()
    new = result.stdout.decode().split()[:2]
    if new in (old, foreign) or new[:1] != ['ssh-ed25519']:
        raise AssertionError('Ключ хоста не сменился')
    dest = remote.address if remote.port == 22 else f'[{remote.address}]:{remote.port}'
    write_text(remote.known_hosts, ' '.join([dest, *new]))
    import time
    deadline = time.monotonic() + 30
    facts['new_connections'] = []
    try:
        while True:
            login = remote.login()
            facts['new_connections'].append(login)
            if login['authenticated']:
                break
            if login['key_rejected'] or time.monotonic() >= deadline:
                raise ValueError('Новый ключ не подтверждён независимым входом')
            time.sleep(1)
        attempt('stale', False)
    finally:
        pin(new)
    attempt('verified', True)
