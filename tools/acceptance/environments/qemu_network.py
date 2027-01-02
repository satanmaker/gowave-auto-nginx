"""Две сети Podman на попытку: для служб и передачи данных, без общих портов на хосте."""
import fcntl
from hashlib import sha256
import ipaddress
import json
from pathlib import Path
import shlex
import struct
import subprocess
from uuid import uuid4

from tools.podman_e2e import fresh_install, ingress, topology
from tools.podman_e2e.podman import require_rootful
from .podman_pair import Pair, PairEngine
from tools.podman_e2e.runner import RunContext
from ..pilot import receipt
from .podman import _cleanup
from .qemu import command


class GuestIngress(ingress.PodmanBackend):
    def spawn_probe(self, container, argv, timeout=ingress.SUMMARY_TIMEOUT_SECONDS):
        operator = self.podman.targets.get(container)
        if operator is None:
            return super().spawn_probe(container, argv, timeout)
        process = subprocess.Popen([*operator.command(), shlex.join(argv)], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
        return ingress.Session(operator.role, process, timeout=timeout)


class Services(Pair):
    def ingress_backend(self):
        return GuestIngress(self.podman)

    def install(self):
        from tools.podman_e2e.terminal_driver import TerminalDriverError
        import re
        try:
            return super().install()
        except TerminalDriverError as error:
            code = re.search(r'; exit=(-?\d+);', str(error))
            self.terminal_failure = {'reason': type(error).__name__,
                                     'exit': int(code[1]) if code else None}
            self.terminal_failure['markers'] = [marker for marker in (
                'No space left', 'Unable to locate', 'Could not resolve', 'Failed to fetch', 'E:',
                'swapfile', 'nginx', 'apt-get', 'dpkg', 'certificate', 'curl:', 'local-node-name',
                'Permission denied', 'not found', 'timed out', 'Illegal instruction', 'Killed', 'Error:')
                if marker in str(error)]
            probe = self.operator.run("df -B1 --output=avail / | tail -1; "
                                      "awk '/^SwapTotal:/ {print $2}' /proc/meminfo; "
                                      "awk '/^oom_kill / {print $2}' /proc/vmstat")
            if probe.returncode == 0:
                free, swap, oom = map(int, probe.stdout.split())
                self.terminal_failure.update(free_bytes=free, swap_kib=swap, oom_kills=oom)
            raise RuntimeError(type(error).__name__) from None

    def _start_target(self):
        self._ca_dir = self.context.secret_dir / 'client-ca'
        self._ca_dir.mkdir(mode=0o700)
        self._issued_root = self.acme.issued_root()
        ca = self.acme.ca_file().read_text()
        (self._ca_dir / topology.CA_FILE_NAME).write_text(ca)
        (self._ca_dir / topology.ISSUED_ROOT_NAME).write_text(self._issued_root)
        (self._ca_dir / topology.ACME_CA_BUNDLE_NAME).write_text(ca.rstrip() + '\n' + self._issued_root.strip() + '\n')

    def create(self):
        topology.AioTopology.create(self)
        self.client_data_ip = self.plan._address(topology.CLIENT_OFFSET, self.plan.data_subnet)
        self.podman.network_connect(self.client_name, self.data_network, ip=self.client_data_ip)
        return self

    def persist_setup(self):
        # Запись усыновления контейнеров не должна описывать гостевые ОС как контейнеры.
        return None

    def devices(self, stack, role, facts):
        args, fds = [], []
        for index, name in enumerate((self.network, self.data_network)):
            info, = json.loads(self.podman._run(['network', 'inspect', name]).stdout)
            if info['labels']['gowave.e2e.run'] != self.context.run_id:
                raise ValueError('Сеть Podman не принадлежит попытке')
            network_interface = info['network_interface']
            tap = stack.enter_context(open('/dev/net/tun', 'r+b', buffering=0))
            # Непостоянный IFF_TAP | IFF_NO_PI исчезает при закрытии последнего дескриптора.
            result = fcntl.ioctl(tap, 0x400454ca, struct.pack('16sH22x', b'gw%d', 0x1002))
            interface = result[:16].split(b'\0')[0].decode()
            command('ip', 'link', 'set', 'dev', interface, 'master', network_interface, 'up')
            if not (Path('/sys/class/net') / interface / 'master').samefile(Path('/sys/class/net') / network_interface):
                raise ValueError('Не подтверждено подключение TAP к интерфейсу сети Podman')
            mac = '52:54:00:' + ':'.join(f'{byte:02x}' for byte in uuid4().bytes[:3])
            facts.setdefault('links', []).append({'tap': interface, 'bridge': network_interface, 'mac': mac})
            fds.append(tap.fileno())
            args.extend(['-netdev', f'tap,id=lan{index},fd={tap.fileno()}', '-device',
                         f'virtio-net-pci,netdev=lan{index},mac={mac}'])
        return args, fds

    def measure(self, operators, facts):
        plan = self.plan
        gateway = str(ipaddress.ip_network(plan.subnet).network_address + 1)
        samples = facts['sources'] = {}
        for role, operator in operators.items():
            guest = facts['guests'][role]
            addresses = {
                'panel': (plan.target_ip, plan.data_target_ip),
                'remote-node-1': (plan.node_ip, plan.data_node_ip),
                'remote-node-2': (plan.second_node_ip, plan.data_second_node_ip),
                'remote-node-3': (plan.third_node_ip, plan.data_third_node_ip),
            }[role]
            for link, address, block in zip(guest['links'], addresses, (plan.subnet, plan.data_subnet), strict=True):
                network = ipaddress.ip_network(block)
                link['prefix'] = network.prefixlen
                script = (f"set -eu; dev=$(grep -lFx '{link['mac']}' /sys/class/net/*/address); "
                          'dev=${dev%/address}; dev=${dev##*/}; ip link set "$dev" up; '
                          f'ip address replace {address}/{network.prefixlen} dev "$dev"; ')
                if address == addresses[0]:
                    script += f'ip route replace default via {gateway} dev "$dev"; '
                operator.run(script).check_returncode()
                config = (f"[Match]\nMACAddress={link['mac']}\n[Network]\n"
                          f'Address={address}/{network.prefixlen}\n')
                if address == addresses[0]:
                    config += f'Gateway={gateway}\nDNS={plan.dns_ip}\nDomains=~{topology.DNS_ZONE_SUFFIX}\n'
                operator.run('mkdir -p /etc/systemd/network').check_returncode()
                destination = f'/etc/systemd/network/05-acceptance-{address}.network'
                operator.upload(destination, config.encode()).check_returncode()
                reader = f'runuser -u systemd-network -- test -r {destination}'
                link['readable_before'] = operator.run(reader).returncode == 0
                operator.run(f'chmod 0644 {destination} && sync {destination} && {reader}').check_returncode()
                link['readable_after'] = True
            operator.run('systemctl enable systemd-networkd.service').check_returncode()
            records = self.dns_query_log()
            start = records.stat().st_size if records.exists() else 0
            zone = topology.DNS_ZONE_SUFFIX
            external = [str(ipaddress.ip_address(value)) for value in self.egress_resolvers]
            config = (f"set -eu; if systemctl is-active --quiet systemd-resolved; then "
                      'mkdir -p /run/systemd/resolved.conf.d; '
                      f"printf '[Resolve]\\nDNS={' '.join(external)}\\nDomains=~.\\n' "
                      '> /run/systemd/resolved.conf.d/90-acceptance.conf; systemctl restart systemd-resolved; '
                      f"dev=$(ip -o route get {plan.dns_ip} | awk '{{print $3}}'); "
                      f'resolvectl dns "$dev" {plan.dns_ip}; resolvectl domain "$dev" ~{zone}; '
                      'resolvectl default-route "$dev" no; resolvectl flush-caches; '
                      'if ! test /etc/resolv.conf -ef /run/systemd/resolve/stub-resolv.conf; then '
                      'test -s /run/systemd/resolve/stub-resolv.conf; '
                      'ln -s /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf.acceptance; '
                      'mv -Tf /etc/resolv.conf.acceptance /etc/resolv.conf; sync /etc; fi; '
                      'printf resolved; else '
                      f"printf 'nameserver %s\\n' {plan.dns_ip} {' '.join(external[:2])} > /etc/resolv.conf; "
                      'printf resolv.conf; fi')
            configured = operator.run(config)
            configured.check_returncode()
            guest['dns_backend'] = configured.stdout.decode()
            dns = operator.run(f'getent ahostsv4 {self.panel_domain}')
            rows = records.read_bytes()[start:].splitlines() if records.exists() else []
            matched = sum(row.get('client', '').split(':')[0] == addresses[0]
                          and row.get('qname', '').rstrip('.') == self.panel_domain and row.get('qtype') == 'A'
                          and row.get('answers') == [plan.target_ip] for row in map(json.loads, rows))
            guest['resolver'] = {'exit': dns.returncode, 'rows': len(dns.stdout.splitlines()),
                                 'queries': len(rows), 'from_guest': matched}
            for link, dest in zip(guest['links'], (plan.dns_ip, plan.data_echo_ip), strict=True):
                route = operator.run(f'ip -j route get {dest}')
                if route.returncode == 0:
                    info, = json.loads(route.stdout)
                    link['source_matches'] = info.get('prefsrc') in addresses
                    link['device'] = info['dev']
                neighbors = operator.run(f'ip -j neigh show to {dest}')
                link['neighbors'] = [entry['state'] for entry in json.loads(neighbors.stdout)]
                stats = Path('/sys/class/net') / link['tap'] / 'statistics'
                for counter in ('rx_packets', 'tx_packets', 'rx_dropped', 'tx_dropped'):
                    link[counter] = int((stats / counter).read_text())
            if not matched or dns.returncode or dns.stdout.split()[:1] != [plan.target_ip.encode()]:
                for name, check in (
                        ('stub', 'grep -Eq "^nameserver +127[.]0[.]0[.]53" /etc/resolv.conf'),
                        ('nss_resolve', 'grep -Eq "^hosts:.* resolve( |$)" /etc/nsswitch.conf'),
                        ('resolved_query', f'resolvectl query -4 {self.panel_domain}'),
                        ('resolved_link', f'resolvectl domain | grep -F -- "~{zone}"')):
                    guest['resolver'][name] = operator.run(check).returncode
                raise ValueError('Не подтверждён адрес Панели из гостя')
            guest['dns'] = True
            mirror = 'deb.debian.org' if self.distribution.startswith('debian') else 'archive.ubuntu.com'
            lookup = operator.run(f'getent ahostsv4 {mirror}')
            guest['mirror_dns'] = lookup.returncode == 0 and bool(lookup.stdout.strip())
            if not guest['mirror_dns']:
                raise ValueError('Гость не разрешил имя зеркала пакетов')
            probe = operator.run(f'timeout 10 bash -c "exec 3<>/dev/tcp/{mirror}/80"')
            guest['mirror_tcp'] = probe.returncode
            if probe.returncode:
                raise ValueError('Гость не подключился к зеркалу пакетов')
            token = uuid4().hex
            script = ("python3 -c 'import http.client,sys; c=http.client.HTTPConnection(sys.argv[1],int(sys.argv[2]),timeout=5); "
                      "c.request(\"POST\",\"/measure\",sys.argv[3],{\"X-Request-Id\":sys.argv[3]}); "
                      "sys.stdout.buffer.write(c.getresponse().read())' "
                      f'{plan.data_echo_ip} {topology.ECHO_HTTP_PORT} {token}')
            result = operator.run(script)
            result.check_returncode()
            if json.loads(result.stdout)['source_ip'] != addresses[1]:
                raise ValueError('Неверный источник передачи')
            receipt((self.echo_dir / 'requests.jsonl').read_bytes().splitlines(), token, addresses[1],
                    sha256(token.encode()).hexdigest(), len(token), samples.setdefault(role, {}))
        token = uuid4().hex
        reply = self.podman.exec(self.client_name, ['python3', '-c',
            'import http.client,sys; c=http.client.HTTPConnection(sys.argv[1],int(sys.argv[2]),timeout=5); '
            'c.request("POST","/measure",sys.argv[3],{"X-Request-Id":sys.argv[3]}); print(c.getresponse().status)',
            plan.data_echo_ip, str(topology.ECHO_HTTP_PORT), token])
        events = (self.echo_dir / 'requests.jsonl').read_bytes().splitlines()
        event, = [row for row in map(json.loads, events) if row['request_id'] == token]
        if reply.stdout.strip() != '403' or not event.get('denied') or event['source_ip'] != self.client_data_ip:
            raise ValueError('Не подтверждён запрет прямой передачи')
        samples['client'] = {'request_id': token, 'status': 403, 'lines': len(events),
                             'source_sha256': sha256(event['source_ip'].encode()).hexdigest()}
        if len({item['source_sha256'] for item in samples.values()}) != len(operators) + 1:
            raise ValueError('Источники неразличимы')


class PanelServices(Services):
    """Та же сеть служб, но без локальной ноды и с тремя адресами выхода."""
    echo_allow_sources = topology.PanelOnlyTopology.echo_allow_sources
    install_script = topology.PanelOnlyTopology.install_script

    def __post_init__(self):
        super().__post_init__()
        self.node2_name = self.context.resource_name('node2')
        self.node3_name = self.context.resource_name('node3')
        self._cascade_engine_hosts = {
            topology.NODE2_DOMAIN: str(self.plan.second_node_ip),
            topology.NODE2_REALITY_DOMAIN: str(self.plan.second_node_ip),
            topology.NODE2_VISION_DOMAIN: str(self.plan.second_node_ip),
            topology.NODE3_DOMAIN: str(self.plan.third_node_ip),
            topology.NODE3_REALITY_DOMAIN: str(self.plan.third_node_ip),
            topology.NODE3_VISION_DOMAIN: str(self.plan.third_node_ip),
        }

    def node_names(self, node=''):
        if node == 'node2':
            return {'dial': topology.NODE2_DOMAIN, 'reality': topology.NODE2_REALITY_DOMAIN,
                    'vision': topology.NODE2_VISION_DOMAIN}
        if node == 'node3':
            return {'dial': topology.NODE3_DOMAIN, 'reality': topology.NODE3_REALITY_DOMAIN,
                    'vision': topology.NODE3_VISION_DOMAIN}
        return super().node_names(node)

    def node_data_ip(self, node=''):
        if node == 'node2':
            return str(self.plan.data_second_node_ip)
        if node == 'node3':
            return str(self.plan.data_third_node_ip)
        return super().node_data_ip(node)

    def devices(self, stack, role, facts):
        args, fds = super().devices(stack, role, facts)
        # Дескрипторы TAP принадлежат ExitStack и переживают смену процесса QEMU.
        self.tap_fds[role] = tuple(fds)
        return args, fds

    def create(self):
        self.tap_fds = {}
        return super().create()

    def zone(self):
        data = super().zone()
        for domain, address in self._cascade_engine_hosts.items():
            data['records'][domain] = {'A': [address]}
        return data

    def install(self):
        return self.dispatch(self.install_script(), topology.INSTALL_TIMEOUT_SECONDS, 'panel-only-install')


class WizardServices(Services, fresh_install.ComposedWizardTopology):
    """Две удалённые ВМ, поочерёдно включаемые в измерение трафика."""


class SingleServices(Services):
    subscription_domains = topology.AioTopology.subscription_domains
    ingress_hosts = topology.AioTopology.ingress_hosts
    ingress_role = topology.AioTopology.ingress_role
    echo_allow_sources = topology.AioTopology.echo_allow_sources


class EmptyServices(SingleServices):
    install_script = topology.PanelOnlyTopology.install_script
    install = PanelServices.install


def start(stack, root, cell, facts, *, panel_only=False):
    require_rootful()
    run = 'qemu-' + uuid4().hex
    facts['network_owner'] = run
    first = cell['steps'][0] if cell.get('steps') else None
    key = first.get('step_id') if isinstance(first, dict) else first
    panel_only = panel_only or key in (
        'panel/install', 'installation/po-install-wizard', 'installation/mn-partial-success') or (
        isinstance(first, dict) and first.get('input_state') == 'clean-panel')
    context = RunContext('panel-only' if panel_only else 'multi-node', root / 'services', 2700,
                         run_id=run, keep=True, distribution=cell['distribution'], secret_dir=root)
    engine = PairEngine(context)
    stack.callback(_cleanup, engine, facts)
    services = PanelServices if panel_only else Services
    if key == 'installation/mn-wizard-flow' or cell.get('node_pack') or any(
            isinstance(step, dict) and step['step_id'] == 'node-management/add-first' for step in cell['steps']):
        services = WizardServices
    elif cell.get('single_target'):
        services = EmptyServices if key == 'panel/install' else SingleServices
    from tools.podman_e2e import matrix
    pack = cell.get('pack', 1)
    vision = topology.VISION_DOMAIN if matrix.pack_includes_vision(pack) else None
    # Panel-only stands keep the Podman compatibility node pack (3), which carries
    # the direct TROJAN-GRPC host the Cascade pair contract preserves.
    remote = cell.get('node_pack') or (3 if panel_only else 1)
    remote_vision = topology.NODE_VISION_DOMAIN if matrix.pack_includes_vision(remote) else None
    return services(engine, distribution=cell['distribution'], vision_domain=vision, node_vision_domain=remote_vision,
                    protocol_pack=pack, node_protocol_pack=remote).create()
