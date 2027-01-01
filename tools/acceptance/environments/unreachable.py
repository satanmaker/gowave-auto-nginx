"""Выбор пропуска после реальных DNS и ICMP в сети попытки."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from tools.podman_e2e import aio, fresh_install, reachability_case, topology
from tools.podman_e2e.terminal_driver import Prompt


def skip(product, facts):
    host = product.require_installed()
    engine = host.podman
    domain = 'missing.testbed.internal'
    address = host.plan._address(249)
    provider = reachability_case.PROVIDER_HOST
    name = host.context.resource_name('reach')
    zone = json.loads(host.dns_zone_file().read_bytes())
    operator = host.operator
    before = aio.panel_probe(product, 'PO-UNREACHABLE', 'cluster')['cluster']
    if any(before[key]['status'] != 200 or before[key]['records'] for key in ('nodes', 'profiles', 'hosts')):
        raise AssertionError('Для пропуска нужна пустая Панель')
    with TemporaryDirectory(dir=host.context.secret_dir) as directory:
        root = Path(directory)
        certificates = reachability_case._generate_certificates(root)
        (root / 'ca.key').unlink()
        source = reachability_case._SERVER_SCRIPT
        bind = 'ThreadingHTTPServer(("127.0.0.1", PORT), Handler)'
        if source.count(bind) != 1:
            raise ValueError('Не найден адрес службы измерений')
        (root / 'server.py').write_text(source.replace(bind, 'ThreadingHTTPServer(("0.0.0.0", PORT), Handler)'))
        (root / 'probe.py').write_text(reachability_case._PROBE_SCRIPT)
        operator.upload('/run/acceptance-reach.pem', certificates['ca'].read_bytes()).check_returncode()
        original = operator.run('cat /etc/hosts')
        original.check_returncode()
        try:
            engine.run(name, topology.FIXTURE_IMAGE, host.network, privileged=False, systemd='false',
                       read_only_repo=False, volumes=[f'{root}:/measure:Z'], extra_args=['--cap-add=NET_RAW'],
                       command=['python3', '/measure/server.py', '/measure', '443', host.plan.dns_ip])
            service = engine.address(name, host.network)
            host.add_dns_records({domain: {'A': [address]}})
            operator.run('cat >> /etc/hosts', payload=f'\n{service} {provider}\n'.encode()).check_returncode()
            probe = operator.run(f'getent ahostsv4 {provider}')
            if probe.returncode or {line.split()[0].decode() for line in probe.stdout.splitlines()} != {service}:
                raise ValueError('Служба измерения не изолирована')
            operator.run(f'curl -sS --retry 5 --retry-connrefused --cacert /run/acceptance-reach.pem '
                         f'https://{provider}/ready -o /dev/null').check_returncode()
            operator.run(f'iptables -I OUTPUT 1 -d {address} -p tcp -j REJECT').check_returncode()
            try:
                prompts = [Prompt('country', 'Country for the check.*code: ', 'DE'),
                           Prompt('domain', 'Node primary domain: ', domain),
                           Prompt('cover', 'Node REALITY domain.*: ', 'missing-cover.testbed.internal'),
                           Prompt('pack', fresh_install.PACK_PROMPT, '1'),
                           Prompt('address', 'Node address for SSH.*: ', address),
                           Prompt('routing', r'Choose 1-4 or preset \[current: off\]: ', 'off'),
                           Prompt('skip', r'2\) skip this node[\s\S]*3\) stop the installation[\s\S]*> ', '2')]
                command = ('set -Eeuo pipefail; cd /repo; source ./gowave-auto.sh; '
                           'export SSL_CERT_FILE=/run/acceptance-reach.pem GOWAVE_REACHABILITY=yes; '
                           f'reachability_prepare {domain}; wizard_add_node_to_panel')
                dialog = operator.dialog(command, prompts, 180)
                facts['exit'] = dialog.exit_code
                facts['answers'] = [step.name for step in dialog.steps if step.answered]
                rows = [json.loads(line) for line in (root / 'events.jsonl').read_bytes().splitlines()]
                attempts = [row for row in rows if row['event'] == 'measurement' and row['kind'] == 'ping']
                facts['local_icmp'] = [row['result'].get('stats') for row in attempts]
                if ({row['target'] for row in attempts} != {domain, address} or len(attempts) != 2
                        or not all(item and item['loss'] == item['total'] > 0 for item in facts['local_icmp'])):
                    raise AssertionError('Нет двух измерений с полной потерей пакетов')
                count = operator.run('iptables -nvxL OUTPUT 1')
                count.check_returncode()
                facts['tcp_packets'] = int(count.stdout.splitlines()[-1].split()[0])
                if (dialog.exit_code or facts['tcp_packets'] or 'reachability: unreachable' not in dialog.transcript
                        or f'Nothing was registered for {domain}' not in dialog.transcript
                        or 'fingerprint' in dialog.transcript.lower() or 'password:' in dialog.transcript.lower()):
                    raise AssertionError('Пропуск до обращения к ноде не подтверждён')
            finally:
                operator.run(f'iptables -D OUTPUT -d {address} -p tcp -j REJECT').check_returncode()
        finally:
            try:
                host.write_dns_zone(zone)
            finally:
                try:
                    operator.run('cat > /etc/hosts && rm -f /run/acceptance-reach.pem',
                                 payload=original.stdout).check_returncode()
                finally:
                    engine._run(['rm', '--ignore', '-f', name])
    if before != aio.panel_probe(product, 'PO-UNREACHABLE', 'cluster')['cluster']:
        raise AssertionError('Пропуск изменил состав объектов Панели')
    facts['inventory_unchanged'] = True
