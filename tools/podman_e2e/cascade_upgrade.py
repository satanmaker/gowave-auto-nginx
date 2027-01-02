"""Upgrade a protected Entry between PO-CASCADE-PAIR and PO-CASCADE-PAIR-NEG."""
from __future__ import annotations

import json
import uuid
from typing import Any

from . import cascade_e2e as cascade, topology
from .podman import wait_until
from .runner import require

CASE_ID = "PO-CASCADE-UPGRADE"
TIMEOUT_SECONDS = 1200
# d9b23dea is no longer published on GitHub; 5a97600f carries the same pinned
# installer contents and yields digest 7c2c1ffa5c407938c89b2def3906be160c0745c3167e471b9cd9502498753e4f.
BASELINE = "5a97600fb6cfe4595edbeef8043f028ad844e569"

# Pin the selected file contents, not GitHub's non-reproducible gzip metadata.
_STAGE = r'''
import hashlib, io, tarfile, urllib.request
prefix = 'gowave-auto-nginx-' + revision + '/'
url = 'https://codeload.github.com/satanmaker/gowave-auto-nginx/tar.gz/' + revision
with urllib.request.urlopen(url, timeout=60) as response:
    archive = response.read(32 * 1024 * 1024)
files = {}
with tarfile.open(fileobj=io.BytesIO(archive), mode='r:gz') as bundle:
    for member in bundle:
        if not member.isfile() or not member.name.startswith(prefix):
            continue
        name = member.name[len(prefix):]
        if name.startswith('modules/') or name in ('gowave-auto.sh', 'assets/backup/gowave-backup.sh'):
            if (name in files or member.size > 2 * 1024 * 1024 or len(files) >= 43
                    or '..' in Path(name).parts or Path(name).is_absolute()):
                raise ValueError('unsafe previous installer archive')
            files[name] = bundle.extractfile(member).read()
digest = hashlib.sha256(b''.join(name.encode() + b'\0' + hashlib.sha256(files[name]).digest()
                                 for name in sorted(files))).hexdigest()
if digest != '7c2c1ffa5c407938c89b2def3906be160c0745c3167e471b9cd9502498753e4f':
    raise ValueError('previous installer digest mismatch')
for name, data in files.items():
    dest = root / 'previous' / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open('xb') as stream:
        stream.write(data)
write_document(root / 'note', read_document(NOTE)[0])
write_document(root / 'service', read_document(SERVICE)[0])
verify_pair(read_service(origin)[0])
'''

_ACCESS = r'''
import json, os, secrets, subprocess, sys, time
from pathlib import Path
from modules.panel_access import LOCAL, GoWaveClient, GoWaveAPIError, probe, records, verify_pair
from modules.panel_credentials import NOTE, SERVICE, panel_settings, read_document, read_note, read_service, write_document
root, revision = Path(sys.argv[1]), sys.argv[2]
os.umask(0o077)
origin, prefix = panel_settings(LOCAL)
url = origin + (prefix.rstrip('/') + '/' if prefix else '')
'''

# Model the profile prepared by the previous release, before native geodata assets existed.
_LEGACY = r'''
state = json.loads(Path('/var/lib/gowave-auto-nginx/state.json').read_text())
profile_uuid = state['cascades']['pair-cas']['entry_node']['profile_uuid']
(_, username, password), _ = read_note(url)
admin = GoWaveClient()
admin.login(username, password)
profile = admin.get_config_profile(profile_uuid)
raw = profile['config']
cfg = json.loads(raw) if isinstance(raw, str) else raw
geodata = cfg.get('geodata')
if isinstance(geodata, dict):
    legacy = {key: value for key, value in geodata.items() if key == 'cron'}
    if legacy:
        cfg['geodata'] = legacy
    else:
        cfg.pop('geodata', None)
admin.request('PATCH', '/api/config-profiles/' + profile_uuid,
              {'name': profile['name'], 'config': json.dumps(cfg, indent=2)})
'''

_CHANGE = r'''
(_, username, old), info = read_note(url)
password = secrets.token_urlsafe(27)
write_document(root / 'password', password)
res = subprocess.run(['./gowave-server', 'rescue'], cwd='/opt/gowave', user='gowave', group='gowave',
                     extra_groups=[], umask=0o077, input=('2\n'+username+'\n'+password+'\n0\n').encode(),
                     capture_output=True, timeout=30, check=True)
assert b'updated successfully' in res.stdout and old != password
admin = GoWaveClient()
admin.login(username, password)
try:
    GoWaveClient().login(username, old)
except GoWaveAPIError as exc:
    assert exc.status_code in (401, 403)
else:
    raise AssertionError('original password still works')
assert os.path.samestat(info, NOTE.lstat())
NOTE.unlink()
'''

_CHECK = r'''
assert not os.path.lexists(NOTE)
assert read_document(root / 'service')[0] == read_document(SERVICE)[0]
values, _ = read_service(origin)
(_, username, _), _ = read_note(url, root / 'note')
admin = GoWaveClient()
admin.login(username, read_document(root / 'password')[0])
assert {r['uuid'] for r in records(admin)} == {values['MANAGEMENT_TOKEN_UUID'], values['SCOPED_TOKEN_UUID']}
manager = verify_pair(values)
state = json.loads((SERVICE.parent / 'state.json').read_text())
link = state['cascades']['pair-cas']
assert link.get('access_mode', 'protected') == 'protected'
profile_id = link['entry_node']['profile_uuid']
profile_cfg = manager.get_config_profile(profile_id)['config']
trunks = [o for o in (profile_cfg.get('outbounds') or []) if isinstance(o, dict) and o.get('tag') == 'cascade-trunk-pair-cas']
assert len(trunks) == 1 and 'vnext' not in (trunks[0].get('settings') or {}), f'expected one flat trunk without vnext (count={len(trunks)})'
rules = profile_cfg['routing']['rules']
allowed = [r for r in rules if r.get('outboundTag') == 'cascade-trunk-pair-cas']
assert allowed and all(r['vlessRoute'] == str(link['vless_route_id']) and
                       r.get('user') == link['compiled_member_ids'] for r in allowed)
subject = manager.get_user_by_username('cas_upgrade_subject')
assert {g['uuid'] for g in subject['activeInternalSquads']} == {state['squadUuid']}
assert str(subject['id']) not in link['compiled_member_ids']
control = manager.get_user_by_username('cas_upgrade_control')
assert str(control['id']) in link['compiled_member_ids']
'''

_REVOKE = r'''
admin.request('DELETE', '/api/tokens/' + values['MANAGEMENT_TOKEN_UUID'])
assert {r['uuid'] for r in records(admin)} == {values['SCOPED_TOKEN_UUID']}
for _ in range(30):
    denied = probe(values, 'MANAGEMENT')
    if denied in ('401', '403'):
        break
    time.sleep(1)
assert denied in ('401', '403') and not probe(values, 'SCOPED')
before = admin.get_config_profile(profile_id)['config']
rc = subprocess.run(['bash', '/repo/gowave-auto.sh', 'cascade', 'reapply', 'pair-cas', '--yes'],
                    capture_output=True, text=True, timeout=90)
assert rc.returncode != 0 and 'recover --panel-access' in rc.stderr and denied in rc.stderr
assert admin.get_config_profile(profile_id)['config'] == before
assert json.loads((SERVICE.parent / 'state.json').read_text()) == state
assert read_document(root / 'service')[0] == read_document(SERVICE)[0] and not os.path.lexists(NOTE)
admin.request('PATCH', '/api/users/' + str(subject['id']), {'activeInternalSquads': []})
assert not admin.get_user_by_username('cas_upgrade_subject')['activeInternalSquads']
print(denied)
'''

_APPLY_MAPPER = r'''
(_, username, password), _ = read_note(url)
admin = GoWaveClient()
admin.login(username, password)
group = __GROUP_UUID__
def allows(host, squad):
    policy = host.get('internalSquads')
    if isinstance(policy, dict):
        mode = str(policy.get('mode') or '').upper()
        ids = {str(item.get('uuid') if isinstance(item, dict) else item)
               for item in (policy.get('squads') or [])}
        return mode == 'ALL' or squad in ids
    if isinstance(policy, list):
        ids = {str(item.get('uuid') if isinstance(item, dict) else item) for item in policy}
        return squad in ids
    return True
hosts = admin.list_hosts()
candidates = [h for h in hosts if isinstance(h, dict)
              and not h.get('vlessRouteId') and not h.get('vless_route_id')
              and allows(h, group)]
assert candidates, 'no direct Host visible to the cascade client group'
target = sorted(candidates, key=lambda item: str(item.get('remark') or ''))[0]
mapper = {'base64': [{'op': 'set', 'to': 'gwMapperPreserved', 'value': 'kept'}]}
admin.request('PATCH', '/api/hosts', {'uuid': target['uuid'], 'mapper': mapper})
readback = [h for h in admin.list_hosts() if isinstance(h, dict) and h.get('uuid') == target['uuid']]
assert len(readback) == 1 and 'gwMapperPreserved' in json.dumps(readback[0].get('mapper')), readback
print('mapper_applied')
'''

_SNAPSHOT_COMMON = r'''
import base64, urllib.request
_SNAP_HOST_FIELDS = (
    'uuid', 'remark', 'address', 'port', 'path', 'sni', 'host', 'alpn', 'fingerprint',
    'securityLayer', 'xhttpExtraParams', 'muxParams', 'sockoptParams', 'finalMask',
    'isDisabled', 'serverDescription', 'vlessRouteId', 'mapper', 'internalSquads',
    'tags', 'configProfileUuid', 'configProfileInboundUuid',
)
def _norm(value, key=''):
    if isinstance(value, dict):
        return {str(k): _norm(v, str(k)) for k, v in sorted(value.items(), key=lambda item: str(item[0]))}
    if isinstance(value, list):
        items = [_norm(item, key) for item in value]
        if key in ('tags', 'squads') or all(isinstance(item, str) for item in items):
            return sorted(items)
        return items
    return value
def _hosts_snapshot(admin):
    result = {}
    for host in admin.list_hosts():
        if not isinstance(host, dict):
            continue
        uid = str(host.get('uuid') or '')
        if not uid:
            continue
        dumped = _norm(host)
        result[uid] = {key: dumped.get(key) for key in _SNAP_HOST_FIELDS}
    return result
def _users_snapshot(admin):
    rows = {}
    for user in admin.list_users():
        if not isinstance(user, dict):
            continue
        name = str(user.get('username') or '')
        if not name:
            continue
        squads = user.get('activeInternalSquads') or []
        ids = sorted(str(item.get('uuid') if isinstance(item, dict) else item) for item in squads)
        rows[name] = {'status': user.get('status'),
                      'trafficLimitBytes': user.get('trafficLimitBytes'),
                      'activeInternalSquads': ids}
    return rows
def _links(short):
    req = urllib.request.Request('http://127.0.0.1:3000/api/sub/' + short,
                                 headers={'User-Agent': 'v2rayNG/1.8.5'})
    with urllib.request.urlopen(req, timeout=20) as response:
        body = response.read().decode('utf-8').strip()
    try:
        raw = base64.b64decode(body + '=' * (-len(body) % 4), validate=False)
    except Exception:
        raw = base64.urlsafe_b64decode(body + '=' * (-len(body) % 4))
    return sorted(line.strip() for line in raw.decode('utf-8').splitlines() if line.strip())
def _control_links(admin):
    controls = [u for u in admin.list_users()
                if isinstance(u, dict) and u.get('username') == 'cas_upgrade_control']
    assert len(controls) == 1, 'control user lookup failed'
    return _links(str(controls[0]['shortUuid']))
'''

_SAVE_SNAPSHOT = _SNAPSHOT_COMMON + r'''
(_, username, password), _ = read_note(url)
admin = GoWaveClient()
admin.login(username, password)
hosts = _hosts_snapshot(admin)
users = _users_snapshot(admin)
links = _control_links(admin)
mapper_hosts = sorted(uid for uid, row in hosts.items()
                      if 'gwMapperPreserved' in str(row.get('mapper') or ''))
assert mapper_hosts, 'Host Mapper rule missing after previous reapply'
assert any('gwMapperPreserved=kept' in line for line in links), 'Host Mapper rule not rendered in share links'
snapshot = {'hosts': hosts, 'users': users, 'control_links': links, 'mapper_hosts': mapper_hosts}
(root / 'snapshot.json').write_text(json.dumps(snapshot, sort_keys=True), encoding='utf-8')
print(json.dumps({'hosts': len(hosts), 'users': len(users), 'links': len(links),
                  'mapper_hosts': len(mapper_hosts)}))
'''

_VERIFY_SNAPSHOT = _SNAPSHOT_COMMON + r'''
snapshot = json.loads((root / 'snapshot.json').read_text(encoding='utf-8'))
(_, username, _), _ = read_note(url, root / 'note')
admin = GoWaveClient()
admin.login(username, read_document(root / 'password')[0])
hosts = _hosts_snapshot(admin)
users = _users_snapshot(admin)
links = _control_links(admin)
problems = []
if hosts != snapshot['hosts']:
    for uid in sorted(set(hosts) | set(snapshot['hosts'])):
        if hosts.get(uid) != snapshot['hosts'].get(uid):
            problems.append('host:' + uid[:8])
if users != snapshot['users']:
    for name in sorted(set(users) | set(snapshot['users'])):
        if users.get(name) != snapshot['users'].get(name):
            problems.append('user:' + name)
if links != snapshot['control_links']:
    problems.append('links')
if not any('gwMapperPreserved=kept' in line for line in links):
    problems.append('mapper-rule')
assert not problems, 'preserved Host/rights/links changed: ' + ','.join(problems[:8])
print(json.dumps({'preserved_hosts': len(hosts), 'preserved_users': len(users),
                  'preserved_links': len(links), 'mapper': True}))
'''

_FORGE_ARCHIVE = r'''
import hashlib, io, json, sqlite3, sys, tarfile, tempfile
from pathlib import Path
root, kind = Path(sys.argv[1]), sys.argv[2]
src = root / 'protected.tar.gz'
dst = root / (kind + '-forged.tar.gz')
with tarfile.open(src, 'r:gz') as tar:
    members = [(m, tar.extractfile(m).read() if m.isfile() else None) for m in tar.getmembers()]
meta = json.loads(next(data for m, data in members if m.name == 'meta.json').decode('utf-8'))
db_name = next(m.name for m, _ in members if m.isfile() and m.name.endswith('opt/gowave/gowave.db'))
db_bytes = next(data for m, data in members if m.name == db_name)
with tempfile.TemporaryDirectory(dir=str(root)) as td:
    dbp = Path(td) / 'db.sqlite'
    dbp.write_bytes(db_bytes)
    conn = sqlite3.connect(str(dbp))
    if kind == 'foreign':
        columns = {row[1] for row in conn.execute('PRAGMA table_info(config_profiles)')}
        assert {'uuid', 'config'} <= columns
        changed = 0
        for uuid, raw in conn.execute('SELECT uuid, config FROM config_profiles').fetchall():
            try:
                cfg = json.loads(raw) if isinstance(raw, str) else raw
            except Exception:
                continue
            if not isinstance(cfg, dict) or not isinstance(cfg.get('outbounds'), list):
                continue
            cfg['outbounds'].append({
                'tag': 'foreign-vnext-exit', 'protocol': 'vless',
                'settings': {'vnext': [{'address': '198.51.100.9', 'port': 443,
                                        'users': [{'id': '11111111-2222-4333-8444-555555555555',
                                                   'encryption': 'none', 'flow': ''}]}]},
                'streamSettings': {'network': 'tcp', 'security': 'tls'},
            })
            conn.execute('UPDATE config_profiles SET config=? WHERE uuid=?',
                         (json.dumps(cfg, indent=2), uuid))
            changed += 1
            break
        assert changed == 1, 'no config profile to forge'
        conn.commit()
    elif kind == 'mux':
        columns = {row[1] for row in conn.execute('PRAGMA table_info(hosts)')}
        column = next((c for c in ('mux_params', 'mux', 'xray_mux', 'extra') if c in columns), None)
        assert column, f'hosts table has no mux column: {sorted(columns)}'
        value = ('{"mux": {"enabled": true}}' if column == 'extra' else '{"enabled": true}')
        row = conn.execute('SELECT uuid FROM hosts LIMIT 1').fetchone()
        assert row, 'no hosts row'
        conn.execute(f'UPDATE hosts SET {column}=? WHERE uuid=?', (value, row[0]))
        conn.commit()
    else:
        raise SystemExit('unknown forge kind')
    conn.commit()
    try:
        conn.execute('PRAGMA wal_checkpoint(TRUNCATE)')
    except sqlite3.Error:
        pass
    conn.close()
    db_new = dbp.read_bytes()
meta['files'] = meta.get('files') or []
for entry in meta['files']:
    if isinstance(entry, dict) and entry.get('path') == 'opt/gowave/gowave.db':
        entry['sha256'] = hashlib.sha256(db_new).hexdigest()
meta_new = json.dumps(meta).encode('utf-8')
with tarfile.open(dst, 'w:gz') as tar:
    for member, data in members:
        if not member.isfile():
            tar.addfile(member)
            continue
        if member.name == 'meta.json':
            data = meta_new
        elif member.name == db_name:
            data = db_new
        info = tarfile.TarInfo(member.name)
        info.size = len(data)
        info.mode = member.mode
        info.uid = 0
        info.gid = 0
        tar.addfile(info, io.BytesIO(data))
print(str(dst))
'''

_LIVE_FOREIGN_SET = r'''
(_, username, _), _ = read_note(url, root / 'note')
admin = GoWaveClient()
admin.login(username, read_document(root / 'password')[0])
state = json.loads((SERVICE.parent / 'state.json').read_text())
profile_id = state['cascades']['pair-cas']['entry_node']['profile_uuid']
profile = admin.get_config_profile(profile_id)
raw = profile['config']
cfg = json.loads(raw) if isinstance(raw, str) else raw
write_document(root / 'profile-original.json', json.dumps(cfg))
bad = json.loads(json.dumps(cfg))
bad.setdefault('outbounds', []).append({
    'tag': 'foreign-live-exit', 'protocol': 'vless',
    'settings': {'vnext': [{'address': '198.51.100.9', 'port': 443,
                            'users': [{'id': '11111111-2222-4333-8444-555555555555',
                                       'encryption': 'none', 'flow': ''}]}]},
    'streamSettings': {'network': 'tcp', 'security': 'tls'},
})
admin.request('PATCH', '/api/config-profiles/' + profile_id,
              {'name': profile['name'], 'config': json.dumps(bad, indent=2)})
current = admin.get_config_profile(profile_id)['config']
current = json.loads(current) if isinstance(current, str) else current
assert any(isinstance(o, dict) and o.get('tag') == 'foreign-live-exit'
           for o in current.get('outbounds') or [])
print('foreign_live_set')
'''

_WAIT_NODES = r'''
(_, username, _), _ = read_note(url, root / 'note')
admin = GoWaveClient()
admin.login(username, read_document(root / 'password')[0])
import time
deadline = time.monotonic() + 120
while time.monotonic() < deadline:
    nodes = admin.list_nodes()
    if nodes and all(node.get('isConnected') is True and node.get('isXrayRunning', True) is not False
                     for node in nodes):
        print('nodes_connected')
        break
    time.sleep(2)
else:
    raise AssertionError('nodes did not reconnect after foreign profile restore')
'''

_LIVE_FOREIGN_RESTORE = r'''
(_, username, _), _ = read_note(url, root / 'note')
admin = GoWaveClient()
admin.login(username, read_document(root / 'password')[0])
state = json.loads((SERVICE.parent / 'state.json').read_text())
profile_id = state['cascades']['pair-cas']['entry_node']['profile_uuid']
profile = admin.get_config_profile(profile_id)
wanted = json.loads((root / 'profile-original.json').read_text())
admin.request('PATCH', '/api/config-profiles/' + profile_id,
              {'name': profile['name'], 'config': json.dumps(wanted, indent=2)})
current = admin.get_config_profile(profile_id)['config']
current = json.loads(current) if isinstance(current, str) else current
assert current == wanted, 'original Entry profile was not restored'
print('foreign_live_restored')
'''

_CLEAN = r'''
if not os.path.lexists(NOTE):
    write_document(NOTE, read_document(root / 'note')[0])
assert read_document(NOTE)[0] == read_document(root / 'note')[0]
assert read_document(SERVICE)[0] == read_document(root / 'service')[0]
(_, username, password), _ = read_note(url)
admin = GoWaveClient()
admin.login(username, password)
verify_pair(read_service(origin)[0])
assert all(admin.get_user_by_username(name) is None for name in ('cas_upgrade_subject', 'cas_upgrade_control'))
'''


def _cached_attempt(product: Any, raw: str, selector: str, expected: str | None) -> str:
    host = product.require_installed()
    before = cascade._receiver_ids(product)
    proc = host.podman.exec(
        host.engine_client(),
        ['python3', '/repo/tools/podman_e2e/cascade_probe.py', 'xray', '--config-file', '-',
         '--ca', f'{topology.CA_MOUNT}/{topology.ACME_CA_BUNDLE_NAME}', '--echo-ip', str(host.plan.data_echo_ip),
         '--echo-http-port', str(topology.ECHO_HTTP_PORT), '--remarks', selector],
        input_text=raw, check=False, timeout=50,
    )
    result = json.loads(proc.stdout)
    if expected is None:
        require(CASE_ID, proc.returncode == 1 and result.get('ok') is False
                and result.get('stage') == 'delivery'
                and result.get('error') in ('RuntimeError', 'ConnectionResetError', 'TimeoutError', 'RemoteDisconnected')
                and cascade._receiver_ids(product) == before, f'saved {selector} was not rejected cleanly')
        return result['error']
    if not result.get('ok'):
        return ''
    http = result['http']
    rid = http['request_id']
    matches = [r for r in cascade._echo_diagnostics(product)['requests'] if r.get('request_id') == rid]
    require(CASE_ID, proc.returncode == 0 and rid and rid not in before[0] and len(matches) == 1
            and http['source_ip'] == matches[0]['source_ip'] == expected, f'wrong observed egress for {selector}')
    return rid


def case_po_cascade_upgrade(product: Any) -> dict[str, Any]:
    """Use the previous installer to compile the grants, then exercise the candidate and its restore."""
    host = product.require_installed()
    original = cascade._panel_state(product)
    pair = original['cascades']['pair-cas']
    require(CASE_ID, 'access_mode' not in pair, 'expected a protected pair without a mode marker')
    root = '/root/cascade-upgrade-' + uuid.uuid4().hex
    steps = {}

    def run(command, label, timeout=180):
        result = product.host_script('set -Eeuo pipefail\numask 077\n' + command, timeout=timeout)
        if result.returncode != 0:
            product.host.context.evidence_text(
                'po-cascade-upgrade-failure.txt',
                f'command: {command}\nexit: {result.returncode}\n'
                f'--- stdout ---\n{(result.stdout or "")[-4000:]}\n'
                f'--- stderr ---\n{(result.stderr or "")[-4000:]}\n',
            )
            require(CASE_ID, False, f'{label} failed, exit {result.returncode}: '
                    f'{((result.stderr or "") + (result.stdout or ""))[-3000:]}')
        return result.stdout.strip()

    def attempt(command, timeout=180):
        return product.host_script('set -Eeuo pipefail\numask 077\n' + command, timeout=timeout)

    def service_identity():
        return run(r'''cd /repo
python3 - <<'PY'
import hashlib, json, subprocess
from pathlib import Path
from modules.panel_credentials import SERVICE
state = Path('/var/lib/gowave-auto-nginx/state.json').read_bytes()
pid = subprocess.check_output(['systemctl', 'show', '-p', 'MainPID', '--value', 'gowave.service'], text=True).strip()
note = Path('/root/gowave-credentials.txt')
print(json.dumps({
    'state': hashlib.sha256(state).hexdigest(),
    'service': hashlib.sha256(SERVICE.read_bytes()).hexdigest(),
    'note': hashlib.sha256(note.read_bytes()).hexdigest() if note.exists() else None,
    'main_pid': pid,
}))
PY''', 'capture service identity')

    def access(body, label):
        return run(f"cd /repo\npython3 -B - {root} {BASELINE} <<'PY'\n{_ACCESS}\n{body}\nPY", label)

    def backup(action, name, previous=False):
        base = root + '/previous' if previous else '/repo'
        run(f'cd {base}\nbash assets/backup/gowave-backup.sh {action} {root}/{name}.tar.gz',
            f'{action} {name}', 300)

    def old_reapply():
        run(f'cd {root}/previous\nbash gowave-auto.sh cascade reapply pair-cas --yes', 'previous reapply')
        cascade.wait_for_node_sync(product)

    def subscription(user):
        return cascade._fetch_sub_on_engine(product, f"https://{host.panel_domain}/api/sub/{user['shortUuid']}/v2ray-json",
                                            'v2rayNG/1.9.0')

    def positive(raw, selector, expected):
        hits = []

        def attempt():
            rid = _cached_attempt(product, raw, selector, str(expected))
            if rid:
                hits.append(rid)
            return bool(rid)

        require(CASE_ID, wait_until(attempt, 60, selector, interval_seconds=2), f'no delivery on {selector}')
        return hits[0]

    def check(stage):
        status = json.loads(run('bash /repo/gowave-auto.sh cascade status pair-cas --json', stage + ' status'))
        row, = status['cascades']
        require(CASE_ID, row['access_mode'] == 'protected' and row['membership_sync']['in_sync']
                and row['vless_route_id'] == pair['vless_route_id'], f'{stage}: protected state was lost')
        access(_CHECK, stage + ' split access and route ACL')
        access(_VERIFY_SNAPSHOT, stage + ' preserved Host Mapper, ports, links and rights')
        fresh = subscription(subject)
        require(CASE_ID, '→' not in fresh and 'node-2 VLESS-REALITY' in fresh,
                f'{stage}: unexpected fresh subscription')
        steps[stage] = {
            'direct_request': positive(saved, 'node-2 VLESS-REALITY', host.plan.data_second_node_ip),
            'refusals': [_cached_attempt(product, saved, '→,' + name, None) for name in cascade.CASCADE_TRANSPORTS],
            'control_request': positive(independent, '→,VLESS-REALITY', host.plan.data_node_ip),
        }

    run(f'mkdir -m 700 {root}', 'private scratch')
    try:
        access(_STAGE, 'prepare verified previous installer')
        backup('backup', 'original')
        backup('verify', 'original')
        try:
            group = pair['client_squad_uuid']
            access(_APPLY_MAPPER.replace('__GROUP_UUID__', repr(group)), 'apply Host Mapper rule')
            subject = cascade._create_user_with_squads(product, 'cas_upgrade_subject', [original['squadUuid'], group])
            control = cascade._create_user_with_squads(product, 'cas_upgrade_control', [group])
            access(_LEGACY, 'simulate previous-release profile without geodata.assets')
            old_reapply()
            saved, independent = subscription(subject), subscription(control)
            # Baseline d9b23dea emits legacy vnext trunk outbounds which Xray 26.12.22 refuses,
            # so pre-upgrade delivery cannot succeed on 26.12.22; verify the legacy vnext
            # schema is present and prove flat-VLESS delivery after upgrade and restore.
            before = access(r"""
values, _ = read_service(origin)
manager = verify_pair(values)
state = json.loads((SERVICE.parent / 'state.json').read_text())
profile_id = state['cascades']['pair-cas']['entry_node']['profile_uuid']
cfg = manager.get_config_profile(profile_id)['config']
trunks = [o for o in (cfg.get('outbounds') or []) if isinstance(o, dict) and o.get('tag') == 'cascade-trunk-pair-cas']
assert len(trunks) == 1 and 'vnext' in (trunks[0].get('settings') or {}), f'expected one legacy vnext trunk (count={len(trunks)})'
print('legacy_vnext_verified')
""", 'verify legacy vnext trunk before upgrade')
            cascade._set_user_squads(product, str(subject['id']), [original['squadUuid']])
            old_reapply()
            legacy = cascade._panel_state(product)['cascades']['pair-cas']
            require(CASE_ID, 'access_mode' not in legacy and str(subject['id']) not in legacy['compiled_member_ids']
                    and str(control['id']) in legacy['compiled_member_ids'], 'previous installer did not revoke the route')
            _cached_attempt(product, saved, '→,VLESS-REALITY', None)
            access(_SAVE_SNAPSHOT, 'save Host Mapper, ports, links and rights snapshot')
            access(_CHANGE, 'change administrator password and delete login note')
            backup('backup', 'protected', previous=True)
            backup('verify', 'protected')
            run('bash /repo/gowave-auto.sh cascade reapply pair-cas --yes', 'upgrade protected profile')
            check('candidate')
            denied = access(_CHECK + _REVOKE, 'revoke management token and refuse reapply')
            positive(independent, '→,VLESS-REALITY', host.plan.data_node_ip)
            backup('restore', 'protected')
            host.podman.exec(host.context.resource_name('node2'), ['systemctl', 'restart', 'gowave-node.service'], timeout=60)
            check('restore')

            refused_archives = {}
            for kind, markers in (
                ('foreign', ('Foreign', 'vnext', 'safely migrated')),
                ('mux', ('manual mux',)),
            ):
                run(f"python3 - {root} {kind} <<'PY'\n{_FORGE_ARCHIVE}\nPY", f'forge {kind} archive')
                run(f"bash /repo/assets/backup/gowave-backup.sh verify {root}/{kind}-forged.tar.gz",
                    f'verify {kind} forged archive')
                install_before = service_identity()
                failed = attempt(f"cd /repo\nbash assets/backup/gowave-backup.sh restore {root}/{kind}-forged.tar.gz")
                combined = (failed.stdout or '') + (failed.stderr or '')
                require(
                    CASE_ID,
                    failed.returncode != 0 and any(marker in combined for marker in markers),
                    f'{kind} archive restore was not refused for the expected reason: rc={failed.returncode} '
                    f'out={combined[-1200:]!r}',
                )
                install_after = service_identity()
                require(
                    CASE_ID,
                    install_before == install_after,
                    f'{kind} refused restore mutated service or state: {install_before} -> {install_after}',
                )
                refused_archives[kind] = 'refused_before_write'

            access(_LIVE_FOREIGN_SET, 'install foreign outbound in Entry profile')
            state_before_foreign = run('sha256sum /var/lib/gowave-auto-nginx/state.json',
                                       'hash state before foreign reapply')
            failed_reapply = attempt('bash /repo/gowave-auto.sh cascade reapply pair-cas --yes', 120)
            combined_reapply = (failed_reapply.stdout or '') + (failed_reapply.stderr or '')
            require(
                CASE_ID,
                failed_reapply.returncode != 0
                and any(marker in combined_reapply
                        for marker in ('Unmanaged outbound', 'Foreign', 'Managed outbound')),
                f'live foreign outbound was not refused: rc={failed_reapply.returncode} '
                f'out={combined_reapply[-1200:]!r}',
            )
            state_after_foreign = run('sha256sum /var/lib/gowave-auto-nginx/state.json',
                                      'hash state after foreign reapply refusal')
            require(CASE_ID, state_before_foreign == state_after_foreign,
                    'refused live foreign reapply mutated state.json')
            access(_LIVE_FOREIGN_RESTORE, 'restore original Entry profile after foreign refusal')
            run('bash /repo/gowave-auto.sh cascade reapply pair-cas --yes', 'reapply pair after foreign restore', 120)
            access(_WAIT_NODES, 'wait for nodes after foreign restore')
            access(_VERIFY_SNAPSHOT, 'preserved Host Mapper, ports, links and rights after refusal checks')
        finally:
            backup('restore', 'original')
            access(_CLEAN, 'restore original credentials and remove temporary users')
            require(CASE_ID, cascade._panel_state(product) == original, 'initial Panel state was not restored')
            cascade.wait_for_node_sync(product)
            product.require_panel_version()
    finally:
        run(f"python3 -c 'import shutil; shutil.rmtree(\"{root}\")'", 'remove private case directory')

    return {'previous_installer': BASELINE, 'previous_requests': before, 'protected_paths': steps,
            'management_refusal': int(denied), 'route_id': pair['vless_route_id'],
            'host_mapper_ports_links_rights_preserved': True,
            'forged_archive_refusals': refused_archives,
            'live_foreign_outbound_refused_before_write': True}
