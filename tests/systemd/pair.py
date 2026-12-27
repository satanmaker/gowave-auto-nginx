import json
import os
import shutil
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

import yaml

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root))
from tools.podman_e2e import acme_fixture, traffic_probe

panel, node, gateway = '10.77.31.10', '10.77.31.11', '10.77.31.1'
zone = 'testbed.internal'
receiver = '198.51.99.30'
started = time.monotonic()
children = []
vms = []
stage = 'setup'

# Dated upstream releases, pinned against Debian SHA512SUMS / Ubuntu SHA256SUMS.
images = {
    'debian-13': (
        'https://cloud.debian.org/images/cloud/trixie/20261217-2695/debian-13-genericcloud-amd64-20261217-2695.qcow2',
        'sha512sum', '95353a3ba8480eb3560ccbb6cff82738d9d0fb066cc30fff9ce8d6978468f8cb82d5b935b8f150d3f481f33dba62be6b2236e7a79111e33569762269867a2e42'),
    'debian-12': (
        'https://cloud.debian.org/images/cloud/bookworm/20261217-2695/debian-12-genericcloud-amd64-20261217-2695.qcow2',
        'sha512sum', '13fdbdd402156a8ba32e985c5fdf25288d6be4e0adb24a99ae3201335d0ccc960cdb484dcb9378ed7706cf56f3294bba74a4e81e2def278f3e7881abbd16d368'),
    'ubuntu-24.04': (
        'https://cloud-images.ubuntu.com/releases/noble/release-20261213/ubuntu-24.04-server-cloudimg-amd64.img',
        'sha256sum', 'ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2'),
    'ubuntu-26.04': (
        'https://cloud-images.ubuntu.com/releases/resolute/release-20261212/ubuntu-26.04-server-cloudimg-amd64.img',
        'sha256sum', '3deac6366b7ab3a2f0c60e96292362ec707ea245c8a5d3cbdff02f5afaa6f1c0'),
}


def mark(label):
    global stage
    stage = label
    rss = sum(int(Path(f'/proc/{vm.pid}/status').read_text().split('VmRSS:')[1].split()[0]) for vm in vms if vm.poll() is None)
    disk = sum(p.stat().st_blocks * 512 for p in Path.cwd().glob('*.qcow2'))
    print(f'{label} t={time.monotonic()-started:.1f}s vm_rss_mib={rss//1024} disks_mib={disk//2**20} free_mib={shutil.disk_usage(".").free//2**20}', flush=True)


def run(*args, data=b'', timeout=120):
    result = sp.run(args, input=data, capture_output=True, timeout=timeout)
    if result.returncode:
        log = (result.stdout + result.stderr).decode(errors='replace')
        hints = ['not found', 'Permission denied', 'timed out', 'certificate', 'resolve', 'failed', 'refused', 'Could not', 'invalid', 'No space', 'unreachable', 'not installed', 'Unable to locate', 'not available', 'unrecognized', 'not supported', 'locked', 'bad gateway', '403', '404', '502', '503']
        print('diagnostics:', [s for s in hints if s.lower() in log.lower()], flush=True)
        raise sp.CalledProcessError(result.returncode, args)
    return result.stdout


def spawn(*args):
    proc = sp.Popen(args, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    children.append(proc)
    return proc


ssh = ['ssh', '-i', 'key', '-oBatchMode=yes', '-oConnectTimeout=4', '-oStrictHostKeyChecking=accept-new', '-oUserKnownHostsFile=known']


def remote(ip, script, timeout=120):
    return run(*ssh, 'root@'+ip, 'bash -s', data=('set -Eeuo pipefail\n'+script+'\n').encode(), timeout=timeout)


def wait_boot(ip, distro, previous=b''):
    for _ in range(120):
        try:
            result = sp.run([*ssh, 'root@'+ip, 'cat /proc/sys/kernel/random/boot_id'], capture_output=True, timeout=12)
        except sp.TimeoutExpired:
            continue  # ssh.socket may accept connections before sshd is ready.
        if result.returncode == 0 and result.stdout.strip() and result.stdout != previous:
            remote(ip, 'cloud-init status --wait >/dev/null || test "$?" = 2', timeout=240)
            actual = remote(ip, '. /etc/os-release; printf "%s-%s" "$ID" "$VERSION_ID"')
            if actual != distro.encode():
                raise RuntimeError('unexpected guest distribution')
            return result.stdout
        if any(vm.poll() is not None for vm in vms):
            raise RuntimeError('guest stopped')
        time.sleep(2)
    raise TimeoutError('boot')


def wait_listeners():
    # A new boot ID and successful panel API calls do not imply that the
    # remote node is already accepting REALITY through its stream frontend.
    ports = {'frontend': '443', 'reality': '8443', 'cover': '9443'}
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        rows = remote(node, 'ss -H -ltn').decode().splitlines()
        listening = {row.split()[3].rsplit(':', 1)[-1] for row in rows}
        missing = [label for label, port in ports.items() if port not in listening]
        if not missing:
            mark('node-listeners-ready')
            return
        mark('waiting-for-' + '-'.join(missing))
        time.sleep(3)
    raise TimeoutError('listeners')


def journey(work, distro):
    url, checksum, digest = images[distro]
    accel = 'kvm' if os.access('/dev/kvm', os.R_OK | os.W_OK) else 'tcg'
    mark('download-'+accel)
    run('curl', '-fsSL', '--retry', '2', '-o', 'base.qcow2', url, timeout=300)
    run(checksum, '-c', '-', data=f'{digest}  base.qcow2\n'.encode())
    mark('network')
    run('ip', 'link', 'add', 'pair0', 'type', 'bridge')  # terminology-guard: allow
    run('ip', 'addr', 'add', gateway+'/24', 'dev', 'pair0')
    run('ip', 'link', 'set', 'pair0', 'up')
    run('ip', 'addr', 'add', receiver+'/32', 'dev', 'lo')
    run('sysctl', '-w', 'net.ipv4.ip_forward=1')
    run('iptables', '-t', 'nat', '-A', 'POSTROUTING', '-s', '10.77.31.0/24', '!', '-o', 'pair0', '-j', 'MASQUERADE')
    run('iptables', '-I', 'FORWARD', '-i', 'pair0', '-j', 'ACCEPT')
    run('iptables', '-I', 'FORWARD', '-o', 'pair0', '-m', 'conntrack', '--ctstate', 'RELATED,ESTABLISHED', '-j', 'ACCEPT')
    names = {panel: ['panel', 'reality', 'vision', 'cover', 'www.cover'], node: ['node', 'node-reality', 'node-vision'], gateway: ['pebble']}
    hosts = {f'{name}.{zone}': ip for ip, labels in names.items() for name in labels}
    mapping = ''.join(f'{ip} {host}\n' for host, ip in hosts.items())
    with open('/etc/hosts', 'a') as f:
        f.write('\n'+mapping)
    spawn('dnsmasq', '--keep-in-foreground', '--conf-file=/dev/null', '--bind-interfaces', '--interface=pair0', '--except-interface=lo', '--dhcp-range=10.77.31.10,10.77.31.11,1h', '--dhcp-host=52:54:00:00:31:10,'+panel, '--dhcp-host=52:54:00:00:31:11,'+node)
    mark('acme')
    acme_fixture.prepare_acme_directory(work/'ca')
    cfg = Path('ca/pebble-config.json')
    obj = json.loads(cfg.read_text())
    obj['pebble'].update(listenAddress=gateway+':14000', managementListenAddress='127.0.0.1:15000')
    cfg.write_text(json.dumps(obj))
    lock = yaml.safe_load((root/'tests/cases/images.lock.yaml').read_text())['images']['acme-pebble']
    run('docker', 'run', '-d', '--name', 'pair-pebble', '--network', 'host', *[f'--add-host={h}:{ip}' for h, ip in hosts.items()], '-v', f'{work}/ca:/fixtures/acme:ro', '-e', 'PEBBLE_WFE_NONCEREJECT=0', '-e', 'PEBBLE_AUTHZREUSE=0', lock['reference']+'@'+lock['digest'], '-config', '/fixtures/acme/pebble-config.json')
    time.sleep(4)
    ca = Path('ca/fixture-root.crt')
    issued = acme_fixture.fetch_issued_root('127.0.0.1', ca, timeout=10, port=15000)
    Path('issued.crt').write_text(issued)
    Path('bundle').write_text(ca.read_text()+'\n'+issued)
    run('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', 'key')
    Path('user').write_text('#cloud-config\n' + yaml.safe_dump({
        'disable_root': False, 'ssh_pwauth': False,
        'users': [{'name': 'root', 'lock_passwd': True,
                   'ssh_authorized_keys': [Path('key.pub').read_text().strip()]}],
        'ssh_genkeytypes': ['ed25519', 'rsa'],
        'runcmd': [['systemctl', 'disable', '--now', 'apt-daily.timer', 'apt-daily-upgrade.timer']],
    }))
    mark('boot-pair')
    for n in ('10', '11'):
        tap = 'tap'+n
        run('ip', 'tuntap', 'add', tap, 'mode', 'tap')
        run('ip', 'link', 'set', tap, 'master', 'pair0', 'up')  # terminology-guard: allow
        Path('meta').write_text(f'instance-id: pair{n}\nlocal-hostname: pair{n}\n')
        run('cloud-localds', n+'.iso', 'user', 'meta')
        run('qemu-img', 'create', '-f', 'qcow2', '-F', 'qcow2', '-b', 'base.qcow2', n+'.qcow2', '8G')
        vms.append(spawn('qemu-system-x86_64', '-accel', accel, '-cpu', 'host' if accel == 'kvm' else 'max', '-m', '3072', '-smp', '2', '-display', 'none', '-serial', 'file:'+n+'.log', '-drive', f'file={n}.qcow2,if=virtio,format=qcow2', '-drive', f'file={n}.iso,if=virtio,format=raw,readonly=on', '-netdev', f'tap,id=nic,ifname={tap},script=no,downscript=no', '-device', f'virtio-net-pci,netdev=nic,mac=52:54:00:00:31:{n}'))
    boots = {ip: wait_boot(ip, distro) for ip in (panel, node)}
    mark('ssh-ready-'+distro)
    for ip in boots:
        remote(ip, 'mkdir -p /etc/gowave-fixture\ncat >> /etc/hosts <<EOF\n'+mapping+'EOF')
        run('scp', *ssh[1:], str(ca), 'issued.crt', 'root@'+ip+':/etc/gowave-fixture/')
    pub = remote(panel, 'ssh-keygen -q -t ed25519 -N "" -f /root/.ssh/id_ed25519; cat /root/.ssh/id_ed25519.pub')
    remote(node, 'echo "'+pub.decode().strip()+'" >> /root/.ssh/authorized_keys')
    hostkey = remote(node, 'cut -d" " -f1,2 /etc/ssh/ssh_host_ed25519_key.pub').decode().strip()
    remote(panel, f'echo "{node} {hostkey}" >> /root/.ssh/known_hosts; ssh -n -oBatchMode=yes root@{node} true')
    archive = run('git', '-c', f'safe.directory={root}', '-C', str(root), 'archive', 'HEAD', 'gowave-auto.sh', 'gowave-node-auto.sh', 'gowave-cleanup.sh', 'modules', 'assets')
    run(*ssh, 'root@'+panel, 'mkdir /root/product && tar -x -C /root/product', data=archive)
    env = f'''cd /root/product
export DEBIAN_FRONTEND=noninteractive GOWAVE_REACHABILITY=never
export GOWAVE_ACME_SERVER=https://pebble.testbed.internal:14000/dir GOWAVE_ACME_TEST_MODE=1
export GOWAVE_ACME_TEST_CA_FILE=/etc/gowave-fixture/fixture-root.crt GOWAVE_ACME_TEST_CA_SHA256={acme_fixture.ca_file_sha256(ca)}
export GOWAVE_TLS_CA_FILE=/etc/gowave-fixture/issued.crt GOWAVE_PODMAN_TEST_MODE=1
export GOWAVE_PODMAN_PANEL_ADDRESS={panel} GOWAVE_PODMAN_NETWORK_CIDR=10.77.31.0/24
export GOWAVE_PANEL_VERSION=1.5.0 GOWAVE_NODE_VERSION=1.1.7 XRAY_SERVER_VERSION=26.11.9
export GOWAVE_COVER_DOMAIN=cover.testbed.internal GOWAVE_COVER_WWW=yes
'''
    mark('install-panel')
    remote(panel, env+'bash gowave-auto.sh install panel.testbed.internal reality.testbed.internal e2e@testbed.internal', 950)
    mark('node-add')
    remote(panel, env+f'bash gowave-auto.sh node add Pair {node} node.testbed.internal node-reality.testbed.internal', 850)
    mark('installed')
    Path('xray').write_bytes(remote(node, 'cat /opt/gowave-node/rw-core'))
    Path('xray').chmod(0o700)
    traffic_probe.XRAY_BINARY = str(work/'xray')
    Path('control').write_text('{"status":0,"delay_ms":0,"close":false,"body":null}')
    spawn('python3', str(root/'tests/fixtures/echo_server.py'), '--listen', receiver, '--http-port', '18080', '--control', 'control', '--log', 'requests')
    for phase in ('before', 'after'):
        if phase == 'after':
            mark('reboot')
            for ip in boots:
                remote(ip, 'systemd-run --on-active=3s systemctl reboot')
            time.sleep(8)
            for ip, boot in boots.items():
                wait_boot(ip, distro, boot)
            mark('both-boot-ids-changed')
        time.sleep(20)
        mark('subscriptions-'+phase)
        tunnel = spawn(*ssh, '-N', '-L', '127.0.0.1:13002:127.0.0.1:3000', 'root@'+panel)
        with tempfile.TemporaryDirectory(dir='/run') as private:
            note = Path(private)/'credentials.txt'
            note.write_bytes(remote(panel, 'cat /root/gowave-credentials.txt'))
            time.sleep(2)
            run('python3', str(root/'tests/systemd/qemu_host_checks.py'), 'subscriptions', '--panel-url', 'http://127.0.0.1:13002', '--credentials', str(note), '--edge-base', 'https://panel.testbed.internal', '--ca', 'bundle', '--payload-dir', phase)
        tunnel.terminate()
        tunnel.wait(timeout=10)
        wait_listeners()
        mark('xray-'+phase)
        flows = traffic_probe.xray_transfers(phase, str(work/'bundle'), receiver+':18080', work, timeout=60, limit=1, match=lambda x: x['server'] in (node, 'node.testbed.internal', 'node-reality.testbed.internal') and x['security']=='reality')
        if not flows or not flows[0]['request_id_match'] or flows[0]['source_ip'] != node:
            raise RuntimeError('remote exit not confirmed')
        mark('node-egress-confirmed-'+phase)


if __name__ == '__main__':
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        os.chdir(tmp)
        try:
            journey(Path(tmp), sys.argv[1])
        except (Exception, SystemExit) as exc:
            print('FAIL', stage, type(exc).__name__, getattr(exc, 'returncode', ''), flush=True)
            if isinstance(exc, traffic_probe.TransferFailure):
                hints = ('refused', 'timeout', 'reset', 'eof', 'rejected', 'handshake', 'no route', 'resolve', 'closed')
                print('transfer-status', exc.status, [s for s in hints if s in str(exc).lower()], flush=True)
            for n in ('10', '11'):
                path = Path(n+'.log')
                if path.exists():
                    log = path.read_text(errors='replace')
                    print(n, [s for s in ['Linux version', 'cloud-init', 'login:', 'Failed', 'panic', 'DHCP', 'No bootable device'] if s in log])
            raise SystemExit(1) from None
        finally:
            for proc in reversed(children):
                proc.terminate()
            sp.run(['docker', 'rm', '-f', 'pair-pebble'], capture_output=True)
