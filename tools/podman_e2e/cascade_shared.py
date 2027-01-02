"""Shared Cascade acceptance against a dedicated runtime deployment and real browser."""
from __future__ import annotations

from collections import Counter
from contextlib import contextmanager
import json
import os
from pathlib import Path
import pwd
import secrets
import select
import shutil
import subprocess
import tempfile
import time

from tools.live_vps.redaction import register_secret
from . import cascade_e2e as cas, subscription_probe, terminal_driver, topology
from .podman import wait_until
from .runner import require

CASE = cas.PO_SHARED_CASE_ID


def _browser_settings(host):
    binary = next((path for name in ('google-chrome', 'chromium', '/opt/helium-browser-bin/helium')
                   if (path := shutil.which(name))), None)
    require(CASE, bool(binary and shutil.which('node')), 'Chromium and Node.js required for Panel UI')
    uid = int(os.environ.get('SUDO_UID') or os.getuid())
    account = pwd.getpwuid(uid) if uid else pwd.getpwnam('nobody')
    credentials = host.podman.exec(host.target_name, ['python3', '-c', '''
import json, sys
sys.path.insert(0, '/repo')
from modules.panel_credentials import panel_settings, read_note
origin, path = panel_settings('http://127.0.0.1:3000')
url = origin + (path.rstrip('/') + '/' if path else '')
(_, login, password), _ = read_note(url)
print(json.dumps(dict(url=url, login=login, password=password)))
'''], check=False, timeout=20)
    require(CASE, credentials.returncode == 0, 'could not read administrative note for UI login')
    settings = json.loads(credentials.stdout)
    register_secret(settings['password'])
    register_secret(settings['url'])
    if settings['login'] != 'admin':
        register_secret(settings['login'])
    pin = host.podman.exec_bash(host.target_name,
        'set -o pipefail; openssl x509 -in /etc/letsencrypt/live/panel.testbed.internal/cert.pem '
        '-noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | openssl base64',
        timeout=20).stdout.strip()
    require(CASE, len(pin) == 44, 'missing TLS public key pin for browser')
    return dict(settings, binary=binary, ip=host.plan.target_ip, uid=account.pw_uid, gid=account.pw_gid, pin=pin)


@contextmanager
def _browser(settings):
    with tempfile.TemporaryDirectory(prefix='shared-ui-') as home:
        if os.getuid() == 0:
            os.chown(home, settings['uid'], settings['gid'])
        with subprocess.Popen(['node', str(Path(__file__).with_name('cascade_browser.mjs'))],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              text=True, start_new_session=True) as proc:
            def send(payload, expected='saved'):
                proc.stdin.write(json.dumps(payload) + '\n')
                proc.stdin.flush()
                require(CASE, select.select([proc.stdout], [], [], 90)[0], 'browser timed out')
                status = proc.stdout.readline().strip()
                require(CASE, status == expected, f'Panel browser failed at {status[:50] or "startup"}')
            try:
                send(dict(settings, home=home), 'ready')
                yield send
            finally:
                proc.stdin.close()
                try:
                    proc.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, 9)
                    proc.wait(timeout=5)


def _deploy(product, entrypoint):
    host = product.host
    podman, panel = host.podman, host.target_name
    node2, node3 = (host.context.resource_name(name) for name in ('node2', 'node3'))
    podman.exec_bash(panel, f"printf '%s echo.testbed.internal\\n' {host.plan.data_echo_ip} >> /etc/hosts")
    cas._install_probe_clients(product, CASE)
    credentials = []
    for node, address, data, domains in (
        (node2, host.plan.second_node_ip, host.plan.data_second_node_ip,
         [topology.NODE2_DOMAIN, topology.NODE2_REALITY_DOMAIN, topology.NODE2_VISION_DOMAIN]),
        (node3, host.plan.third_node_ip, host.plan.data_third_node_ip,
         [topology.NODE3_DOMAIN, topology.NODE3_REALITY_DOMAIN, topology.NODE3_VISION_DOMAIN]),
    ):
        password = secrets.token_urlsafe(32)
        register_secret(password)
        cas._prepare_auto_wizard_node(host, node, address, data, domains, password, case_id=CASE)
        credentials.extend([cas._ssh_host_fingerprint(podman, node), password])
    wizard = cas._drive_auto_terminal(
        host, CASE, cas._auto_terminal_argv(host, entrypoint, ['install'], draft=True),
        cas._auto_wizard_prompts(host, *credentials, shared=True),
        evidence_name='shared-install', completion='GoWave Auto NGINX Installation Complete',
        driver_timeout=1200, finish_timeout=900, forbidden_markers=('failed to fetch a security report',),
    )
    require(CASE, 'saved or hidden records' in wizard and 'without rebuilding routes' in wizard,
            'shared Wizard did not disclose saved access and Panel-only user management')
    first, = cas._panel_state(product)['cascades'].values()
    require(CASE, first['access_mode'] == 'shared' and first['direct_entry'] and first['direct_exit'],
            'Wizard did not publish the confirmed shared Entry and both direct sides')
    host.add_dns_records({topology.NODE_VISION_DOMAIN: {'A': [host.plan.node_ip]}})
    host.pin_node_trust()
    podman.exec_bash(host.node_name, f"printf '%s echo.testbed.internal\\n' {host.plan.data_echo_ip} >> /etc/hosts")
    ca = f'{topology.CA_MOUNT}/{topology.ACME_CA_BUNDLE_NAME}'
    podman.exec(host.node_name, ['bash', '-c', f'mkdir -p {topology.CA_MOUNT} && cat > {ca}'],
                input_text=(host._ca_dir / topology.ACME_CA_BUNDLE_NAME).read_text())
    podman.exec(host.engine_client(), ['bash', '-c', 'cat >> /etc/hosts'],
                input_text=f'{host.plan.node_ip} {topology.NODE_VISION_DOMAIN}\n')
    added = host.node_add('node-one', vision_domain=topology.NODE_VISION_DOMAIN, protocol_pack=4,
                          observe=False, environment=cas._auto_runtime_env(host),
                          evidence_prefix='shared-node-one')
    require(CASE, added.ok, 'adding the second Exit failed')
    state = cas._panel_state(product)
    rc, _, _ = cas._run_gowave_cli(product, 'cascade add --entry node-two --exit node-one --no-recipients --yes')
    require(CASE, rc != 0 and state == cas._panel_state(product), 'mixed access modes accepted or state changed')
    prompts = cas._auto_menu_prompts('node-two', 'node-one')
    index = next(i for i, p in enumerate(prompts) if p.name == 'cascade-access')
    prompts[index] = terminal_driver.Prompt('cascade-access', prompts[index].pattern, 'y')
    menu = cas._drive_auto_terminal(
        host, CASE, cas._auto_terminal_argv(host, entrypoint, []), prompts,
        evidence_name='shared-menu', completion='Applying Cascade', driver_timeout=900, finish_timeout=60,
        forbidden_markers=('The action exited with status',),
    )
    scope = menu.partition('Enable shared access?')[0]
    require(CASE, 'saved or hidden records' in scope and 'direct egress' in scope
            and 'node-three' in scope and 'node-one' in scope, 'missing affected directions before menu confirmation')
    rc, status, _ = cas._run_gowave_cli(product, 'cascade status --json')
    require(CASE, rc == 0, 'shared status failed')
    rows = json.loads(status)['cascades']
    require(CASE, len(rows) == 2 and all(r['access_mode'] == 'shared' and r['membership_sync'] is None
                                         and r['subscription_members'] == 1 for r in rows),
            'shared status reports a membership snapshot or an unexpected recipient')
    return node2, node3


def _api(product, method, path, body=None):
    code, reply = cas._panel_api(product, method, '/api/' + path, body)
    require(CASE, code in (200, 201, 204), f'{method} {path.split("/")[0]}: HTTP {code}')
    return (reply or {}).get('response')


def _profile(product, profile_id):
    profile, = [p for p in _api(product, 'GET', 'config-profiles')['configProfiles'] if p['uuid'] == profile_id]
    return profile['config']


def _layout(product, state):
    host = product.host
    published = {h['uuid']: h for h in _api(product, 'GET', 'hosts')}
    layout = {}
    links = state['cascades']
    require(CASE, set(links) == {'cascade-1', 'menu-cas'}, 'unexpected Cascade IDs')
    entry, exit_b, exit_c = ('node-two', 'node-three', 'node-one')
    addresses = {entry: host.plan.data_second_node_ip, exit_b: host.plan.data_third_node_ip,
                 exit_c: host.plan.data_node_ip}
    direct = {n['name']: n['hostUuids'] for n in state['nodes']}
    require(CASE, set(direct) == set(addresses), 'wrong set of direct nodes')
    for cid, name in [('cascade-1', exit_b), ('menu-cas', exit_c)]:
        link = links[cid]
        require(CASE, link['entry_node']['name'] == entry and link['exit_node']['name'] == name
                and link['access_mode'] == 'shared' and 'compiled_member_ids' not in link,
                'shared mode not persisted consistently')
        direct[cid] = link['managed_host_uuids']
        addresses[cid] = addresses[name]
    for key, ids in direct.items():
        transports = list(cas.CASCADE_TRANSPORTS)
        if key not in links:
            transports.append('TROJAN-GRPC')
        actual = []
        for uid in ids:
            h = published[uid]
            label = h['remark']
            actual.append(label.rsplit(' ', 1)[-1])
            require(CASE, label not in layout and ('→' in label) == (key in links) and h['port'] == 443,
                    f'wrong Host identity or port for {key}')
            if key in links:
                baseline, = [published[k] for k in direct[entry] if published[k]['remark'].endswith(' ' + actual[-1])]
                require(CASE, all(h[k] == baseline[k] for k in ('address', 'sni', 'port')),
                        f'additional DNS, SNI or port for {key}')
            layout[label] = (key, str(addresses[key]))
        require(CASE, Counter(actual) == Counter(transports), f'wrong transport set for {key}: {actual}')
    return layout


def _subscription(product, user, engine='xray'):
    suffix, ua = ('v2ray-json', 'v2rayNG/1.9.0') if engine == 'xray' else ('mihomo', 'ClashMeta/1.19.0')
    register_secret(user['shortUuid'])
    url = f"https://{product.host.panel_domain}/api/sub/{user['shortUuid']}/{suffix}"
    return cas._fetch_sub_on_engine(product, url, ua)


def _records(raw, engine='xray'):
    if engine == 'xray':
        return Counter(i['remarks'] for i in json.loads(raw))
    return Counter(i['name'] for i in subscription_probe.scan_mihomo(raw)['proxy_endpoints'])


def _transfer(product, raw, label, expected, *, engine='xray', size=0, udp=False):
    marker = secrets.token_hex(16)
    before = cas._receiver_ids(product)[0]
    deadline = time.monotonic() + (25.0 if expected is not None else 0.0)
    while True:
        result = cas._probe_engine(product, engine=engine, sub_url=raw, saved_config=True,
                                   target_substr=label, post_bytes=size, send_udp=udp, udp_marker=marker)
        diag = cas._echo_diagnostics(product)
        picked = result.get('remarks' if engine == 'xray' else 'proxy')
        if expected is None:
            require(CASE, not result.get('ok') and picked == label and result.get('stage') == 'delivery'
                    and not any(r['request_id'] not in before for r in diag['requests'] if r.get('request_id')),
                    f'expected a receiver-confirmed refusal with a running client for {label}')
            return result['error']
        rid = (result.get('http') or {}).get('request_id')
        hits = [r for r in diag['requests'] if r.get('request_id') == rid]
        if (not result.get('ok') or not rid or not hits) and time.monotonic() < deadline:
            time.sleep(2.0)
            continue
        require(CASE, result.get('ok') and picked == label and rid and rid not in before
                and len(hits) == 1 and hits[0]['source_ip'] == expected and hits[0]['body_length'] == size,
                f'{engine} delivery mismatch: {label}, error={result.get("error")}, hits={len(hits)}')
        if udp:
            sources = [r['source_ip'] for r in diag['udp_requests'] if r.get('payload_text') == marker]
            require(CASE, result['udp']['ok'] and sources == [expected], f'{engine}: UDP/443 mismatch for {label}')
        return dict(engine=engine, label=label, source=hits[0]['source_ip'], request_id=rid,
                    udp_marker=marker if udp else None, bytes=hits[0]['body_length'])


def _label(layout, key, transport='VLESS-REALITY'):
    value, = [name for name, (route, _) in layout.items() if key == route and name.endswith(' ' + transport)]
    return value


def _positive(product, raw, layout, key, transport='VLESS-REALITY'):
    label = _label(layout, key, transport)
    return _transfer(product, raw, label, layout[label][1])


def _negative(product, raw, layout, key, transport='VLESS-REALITY'):
    return _transfer(product, raw, _label(layout, key, transport), None)


def _wait_positive(product, raw, layout, key):
    label = _label(layout, key)
    expected = layout[label][1]

    def ready():
        data = cas._probe_engine(product, engine='xray', sub_url=raw, saved_config=True, target_substr=label)
        if not data.get('ok'):
            return False
        rid = data['http']['request_id']
        require(CASE, [r['source_ip'] for r in cas._echo_diagnostics(product)['requests']
                       if r.get('request_id') == rid] == [expected], f'wrong live exit for {key}')
        return True
    require(CASE, wait_until(ready, 55, 'shared route recovery', 2), f'{key} did not recover')


def _core(host, node):
    result = host.podman.exec(node, ['python3', '-c', r'''
from pathlib import Path
for path in Path('/proc').glob('[0-9]*/cmdline'):
    try:
        args = path.read_bytes().split(b'\0')
        if args[0].endswith(b'rw-core') and args[1:2] == [b'run'] and not {b'-test', b'--test'}.intersection(args):
            print(path.parent.name, (path.parent / 'stat').read_text().split()[21])
    except (FileNotFoundError, ProcessLookupError):
        pass
'''], timeout=15)
    core, = result.stdout.splitlines()
    return core


def _lifecycle(product, layout, links, default, entry):
    host = product.host
    groups = [link['client_squad_uuid'] for link in links.values()]
    user = cas._create_user_with_squads(product, 'shared_lifecycle', groups, traffic_limit_bytes=1_000_000)
    path = f'users/{user["id"]}'
    raw = _subscription(product, user)
    _wait_positive(product, raw, layout, 'cascade-1')
    before = cas._user_record(product, user['username'])['userTraffic']['usedTrafficBytes']
    sent = 0
    for key in ('node-two', 'cascade-1', 'menu-cas'):
        label = _label(layout, key)
        sent += _transfer(product, raw, label, layout[label][1], size=196608)['bytes']

    def usage():
        return cas._user_record(product, user['username'])['userTraffic']['usedTrafficBytes'] - before
    require(CASE, wait_until(lambda: usage() >= sent, 90, 'shared traffic counter', 3), 'quota was not charged')
    charged = usage()
    require(CASE, sent <= charged < sent * 1.1, f'aggregate usage mismatch: {charged} for {sent} bytes')
    marker1, marker2 = secrets.token_hex(16), secrets.token_hex(16)
    quic = cas._probe_open_quic(
        product, sub_url=f"https://{host.panel_domain}/api/sub/{user['shortUuid']}/mihomo",
        target_substr=_label(layout, 'menu-cas', 'HYSTERIA2'), marker_before=marker1, marker_after=marker2,
        exhaust_bytes=524288, observe_seconds=35,
    )
    limited = cas.wait_for_user_limited(product, user['username'])
    require(CASE, quic.get('ok') and limited.get('status') == 'LIMITED', 'quota not exhausted on open HY2')
    diag = cas._echo_diagnostics(product)['udp_requests']
    for marker, delivered in ((marker1, True), (marker2, quic['continued_on_open_quic'])):
        hits = [e['source_ip'] for e in diag if e.get('payload_text') == marker]
        require(CASE, hits == ([str(host.plan.data_node_ip)] if delivered else []), 'open HY2 marker mismatch')
    denied = {}

    def check_off(status):
        require(CASE, wait_until(lambda: cas._user_record(product, user['username']).get('status') == status,
                                 110, 'Panel account transition', 3), f'Panel did not report {status}')
        _positive(product, default, layout, 'menu-cas')
        denied[status] = [_negative(product, raw, layout, key) for key in ('node-two', 'cascade-1', 'menu-cas')]
        denied[status].append(_negative(product, raw, layout, 'menu-cas', 'HYSTERIA2'))

    check_off('LIMITED')
    _api(product, 'PATCH', path, {'trafficLimitBytes': 0, 'status': 'ACTIVE'})
    _wait_positive(product, raw, layout, 'menu-cas')
    _api(product, 'PATCH', path, {'status': 'DISABLED'})
    check_off('DISABLED')
    _api(product, 'PATCH', path, {'status': 'ACTIVE'})
    _wait_positive(product, raw, layout, 'cascade-1')
    _api(product, 'PATCH', path, {'expireAt': '2020-01-01T00:00:00.000Z'})
    check_off('EXPIRED')
    _api(product, 'PATCH', path, {'expireAt': '2035-01-01T00:00:00.000Z'})
    _wait_positive(product, raw, layout, 'node-two')
    _api(product, 'POST', path + '/actions/revoke', {'revokeOnlyPasswords': False})
    renewed = cas._user_record(product, user['username'])
    require(CASE, renewed['vlessUuid'] != user['vlessUuid'] and renewed['shortUuid'] != user['shortUuid'],
            'Panel did not rotate both the UUID and the subscription')
    new = _subscription(product, renewed)
    _wait_positive(product, new, layout, 'node-two')
    denied['ROTATED'] = []
    for key in ('node-two', 'cascade-1', 'menu-cas'):
        _positive(product, new, layout, key)
        denied['ROTATED'].append(_negative(product, raw, layout, key))
    initial = _core(host, entry)
    try:
        host.podman.exec(host.target_name, ['systemctl', 'stop', 'gowave'], timeout=60)
        _positive(product, new, layout, 'cascade-1')
    finally:
        host.podman.exec(host.target_name, ['systemctl', 'start', 'gowave'], timeout=60)
    if getattr(host, 'qemu_state', None) is not None:
        wait = host.operator.run(
            "python3 - <<'PY'\n"
            "import socket, time\n"
            "end = time.monotonic() + 60\n"
            "while time.monotonic() < end:\n"
            "    try:\n"
            "        sock = socket.create_connection(('127.0.0.1', 3000), 2); sock.close()\n"
            "        print('open'); break\n"
            "    except OSError:\n"
            "        time.sleep(1)\n"
            "else:\n"
            "    raise SystemExit(1)\n"
            "PY",
            timeout=75,
        )
        require(CASE, wait.returncode == 0, 'Panel did not reopen port 3000 after restart')
    else:
        host.podman.wait_tcp(host.target_name, '127.0.0.1', 3000, timeout_seconds=60)
    host.podman.exec(entry, ['systemctl', 'restart', 'gowave-node'], timeout=90)
    cas.wait_for_node_sync(product)
    _wait_positive(product, new, layout, 'menu-cas')
    require(CASE, _core(host, entry) != initial, 'Node restart did not replace the serving core')
    raw = new
    _api(product, 'DELETE', path)
    check_off(None)
    return {'charged_bytes': charged, 'payload_bytes': sent, 'denied': {str(k): v for k, v in denied.items()},
            'open_quic_after': quic['continued_on_open_quic'], 'observation_seconds': quic['observe_seconds']}


def _isolation(product, layout, links, default, node3):
    host = product.host
    neighbor = _core(host, node3)
    try:
        host.podman.exec(host.node_name, ['systemctl', 'stop', 'gowave-node'], timeout=60)
        _positive(product, default, layout, 'cascade-1')
        _positive(product, default, layout, 'node-two')
        failure = _negative(product, default, layout, 'menu-cas')
    finally:
        host.podman.exec(host.node_name, ['systemctl', 'start', 'gowave-node'], timeout=60)
    _wait_positive(product, default, layout, 'menu-cas')
    old = links['menu-cas']
    old_mark = old['vless_route_id']
    operator = host.podman.exec(host.target_name, ['python3', '-c', '''
import json, sys
sys.path.insert(0, '/repo/tools/podman_e2e')
from panel_surface import Panel, login, read_credentials, Path
p = Panel()
login(p, *read_credentials(Path('/root/gowave-credentials.txt')))
profile_id, mark = json.load(sys.stdin)
profiles = p.call('GET', '/api/config-profiles')[1]['response']['configProfiles']
profile, = [r['config'] for r in profiles if r['uuid'] == profile_id]
trunk, = [o for o in profile['outbounds'] if o['tag'] == 'cascade-trunk-cascade-1']
trunk['tag'] = 'operator-exit'
config = {'inbounds': [], 'outbounds': [{'protocol': 'blackhole', 'tag': 'BLOCK'}, trunk],
          'routing': {'rules': [{'type': 'field', 'vlessRoute': str(mark), 'outboundTag': 'operator-exit'}]}}
code, response = p.call('POST', '/api/config-profiles', {'name': 'Operator independent link', 'config': config})
assert code == 201
print(response['response']['uuid'])
'''], input_text=json.dumps([old['entry_node']['profile_uuid'], old_mark]), check=False, timeout=60)
    require(CASE, operator.returncode == 0, 'could not create independent operator Cascade profile')
    operator_uuid = operator.stdout.strip()
    operator_profile = _profile(product, operator_uuid)
    before = cas._panel_state(product)
    profile_id = old['entry_node']['profile_uuid']
    original = _profile(product, profile_id)
    change = '''
import json, sys
sys.path.insert(0, '/repo')
from modules.cascade_cli import GoWaveClient, DEFAULT_STATE_PATH, DEFAULT_PANEL_URL
client = GoWaveClient.management(DEFAULT_STATE_PATH, DEFAULT_PANEL_URL)
uid, config = json.load(sys.stdin)
client.patch_config_profile(uid, client.get_config_profile(uid)['name'], config)
'''
    def patch(config):
        host.podman.exec(host.target_name, ['python3', '-c', change],
                         input_text=json.dumps([profile_id, config]), timeout=60)

    edited = json.loads(json.dumps(original))
    edited['routing']['rules'].insert(1, {'type': 'field', 'domain': ['full:operator.invalid'], 'outboundTag': 'BLOCK'})
    try:
        patch(edited)
        rc, _, err = cas._run_gowave_cli(product, 'cascade remove menu-cas --yes')
        require(CASE, rc != 0 and 'operator rules' in err and _profile(product, profile_id) == edited
                and cas._panel_state(product) == before, 'operator rule overwritten or conflict not diagnosed')
    finally:
        patch(original)
    cas.wait_for_node_sync(product)
    _wait_positive(product, default, layout, 'menu-cas')
    rc, _, _ = cas._run_gowave_cli(product, 'cascade remove menu-cas --yes')
    require(CASE, rc == 0, 'could not remove one shared Cascade')
    state = cas._panel_state(product)
    require(CASE, set(state['cascades']) == {'cascade-1'}
            and old_mark in state['cascadeRetiredRoutes'][old['entry_node']['uuid']]
            and not set(old['managed_host_uuids']).intersection(h['uuid'] for h in _api(product, 'GET', 'hosts')),
            'removed direction remained published or its mark was not retired')
    cas.wait_for_node_sync(product)
    _wait_positive(product, default, layout, 'cascade-1')
    _positive(product, default, layout, 'node-two')
    removed = [_negative(product, default, layout, 'menu-cas', t) for t in cas.CASCADE_TRANSPORTS]
    user = cas._user_record(product, 'default-user')
    cmd = f"cascade add --entry node-two --exit node-one --id menu-cas --shared-access --default-user-id {user['id']} --yes"
    rc, _, _ = cas._run_gowave_cli(product, cmd + f' --route-id {old_mark}', extra_env=cas._auto_runtime_env(host))
    require(CASE, rc != 0 and state == cas._panel_state(product), 'retired mark was reusable')
    rc, _, _ = cas._run_gowave_cli(product, cmd, extra_env=cas._auto_runtime_env(host), timeout=600)
    require(CASE, rc == 0, 'could not recreate the shared link')
    current = cas._panel_state(product)['cascades']['menu-cas']
    require(CASE, current['vless_route_id'] != old_mark and _core(host, node3) == neighbor
            and _profile(product, operator_uuid) == operator_profile, 'reused route or changed another profile/core')
    _positive(product, _subscription(product, user), layout, 'menu-cas')
    _negative(product, default, layout, 'menu-cas')
    _positive(product, default, layout, 'cascade-1')
    return {'failure': failure, 'removed': removed, 'retired': old_mark, 'replacement': current['vless_route_id']}


def _ui_grants(product, layout, links, settings, entry, node3):
    host = product.host
    groups = {k: v['client_squad_uuid'] for k, v in links.items()}
    names = {s['uuid']: s['name'] for s in cas._internal_squads(product)}
    first, second = 'cascade-1', 'menu-cas'
    pair = ['shared_alice', 'shared_bob']
    profile_id = links[first]['entry_node']['profile_uuid']
    routing = _profile(product, profile_id)['routing']
    host.podman.exec(host.target_name, ['test', '-r', '/harness/tools/podman_e2e/panel_surface.py'])
    for node in (host.target_name, entry, node3, host.node_name):
        host.podman.exec_bash(node, '''set -Eeuo pipefail
cd /
if mountpoint -q /repo; then umount /repo; fi
rm -f -- /repo/gowave-auto.sh
test ! -e /repo/gowave-auto.sh
rm -rf -- /opt/gowave-auto-nginx-dist /opt/gowave-auto-nginx-probe
rm -f -- /usr/local/sbin/gowave-auto.sh
test ! -e /opt/gowave-auto-nginx-dist/current/gowave-auto.sh
if systemctl list-unit-files --no-legend | grep -Ei 'cascade.*(service|timer)'; then exit 1; fi
if grep -riE 'cascade[[:space:]]+reapply' /etc/cron.d /etc/crontab /var/spool/cron 2>/dev/null; then exit 1; fi
''', timeout=40)

    def snapshot():
        proc = host.podman.exec(host.target_name, ['python3', '-c', '''
import json, sys
sys.path.insert(0, '/harness/tools/podman_e2e')
from panel_surface import Panel, login
user, password, profile = json.load(sys.stdin)
p = Panel()
assert login(p, user, password)['token_present']
profiles = p.call('GET', '/api/config-profiles')[1]['response']['configProfiles']
routing, = [r['config']['routing'] for r in profiles if r['uuid'] == profile]
users = p.call('GET', '/api/users?size=100&start=0')[1]['response']['users']
print(json.dumps([routing, {u['username']: {'shortUuid': u['shortUuid'],
    'groups': sorted(g['uuid'] for g in u['activeInternalSquads'])} for u in users}]))
'''], input_text=json.dumps([settings['login'], settings['password'], profile_id]), check=False, timeout=60)
        require(CASE, proc.returncode == 0, 'Panel readback without installer failed')
        current, users = json.loads(proc.stdout)
        require(CASE, current == routing, 'user edit rebuilt the shared routing table')
        return users

    before = snapshot()
    require(CASE, not set(pair).intersection(before), 'UI test identities already exist')
    evidence = []
    with _browser(settings) as send:
        def save(kind, users, allowed):
            send(dict(kind=kind, users=users, squads={names[g]: k in allowed for k, g in groups.items()}))
            after = snapshot()
            require(CASE, after['default-user'] == before['default-user'], 'unrelated account changed')
            for name in users:
                require(CASE, after[name]['groups'] == sorted(groups[k] for k in allowed),
                        'Panel did not apply exact UI selection')
            evidence.append({'action': kind, 'users': len(users), 'directions': allowed})
            return after

        for name in pair:
            created = save('create', [name], [first, second])
        saved = _subscription(product, created[pair[0]])
        require(CASE, _records(saved) == Counter(layout.keys()), 'new UI user did not receive all paths')
        _wait_positive(product, saved, layout, first)
        _positive(product, saved, layout, second)
        hidden = save('edit', pair[:1], [second])
        visible = _subscription(product, hidden[pair[0]])
        require(CASE, _records(visible) == Counter(label for label, (key, _) in layout.items()
                                                  if key in (second, 'node-one')),
                'removed direction still visible in fresh subscription')
        _positive(product, visible, layout, second)
        _positive(product, saved, layout, first)
        _positive(product, saved, layout, 'node-two')
        restored = save('edit', pair[:1], [first, second])
        require(CASE, _records(_subscription(product, restored[pair[0]])) == Counter(layout.keys()),
                'UI regrant lost or duplicated records')
        save('bulk', pair, [first])
        _positive(product, saved, layout, second)
        none = save('bulk', pair, [])
        _positive(product, _subscription(product, none['default-user']), layout, second)
        for key in ('node-two', first, second):
            _negative(product, saved, layout, key)
        _negative(product, saved, layout, first, 'HYSTERIA2')
        save('bulk', pair, [first, second])
        _wait_positive(product, saved, layout, first)
    host.podman.exec(entry, ['systemctl', 'restart', 'gowave-node'], timeout=90)
    _wait_positive(product, saved, layout, second)
    require(CASE, snapshot()['default-user'] == before['default-user'], 'user changed after restart')
    return evidence


def verify_shared_entry(product, entrypoint):
    entry, node3 = _deploy(product, entrypoint)
    state = cas._panel_state(product)
    layout = _layout(product, state)
    links = state['cascades']
    profile_id = links['cascade-1']['entry_node']['profile_uuid']
    routing = _profile(product, profile_id)['routing']
    require(CASE, len(layout) == 28 and not any('user' in rule for rule in routing['rules']),
            'shared profile contains per-user rules or an incomplete layout')
    user = cas._user_record(product, 'default-user')
    saved = _subscription(product, user)
    for key in ('node-two', 'node-three', 'node-one', 'cascade-1', 'menu-cas'):
        _wait_positive(product, saved, layout, key)
    transfers = []
    for engine, raw in [('xray', saved), ('mihomo', _subscription(product, user, 'mihomo'))]:
        require(CASE, _records(raw, engine) == Counter(layout.keys()), f'{engine}: records differ from 6+6+6+5+5')
        for label, (_, expected) in layout.items():
            transfers.append(_transfer(product, raw, label, expected, engine=engine, udp=label.endswith('HYSTERIA2')))
    require(CASE, len({r['request_id'] for r in transfers}) == 56, 'receiver did not see 56 distinct requests')
    lifecycle = _lifecycle(product, layout, links, saved, entry)
    require(CASE, _profile(product, profile_id)['routing'] == routing, 'user lifecycle changed shared routes')
    isolation = _isolation(product, layout, links, saved, node3)
    state = cas._panel_state(product)
    grants = _ui_grants(product, _layout(product, state), state['cascades'], _browser_settings(product.host), entry, node3)
    return dict(transfers=transfers, lifecycle=lifecycle, isolation=isolation, ui_grants=grants)
