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
        finally:
            backup('restore', 'original')
            access(_CLEAN, 'restore original credentials and remove temporary users')
            require(CASE_ID, cascade._panel_state(product) == original, 'initial Panel state was not restored')
            cascade.wait_for_node_sync(product)
            product.require_panel_version()
    finally:
        run(f"python3 -c 'import shutil; shutil.rmtree(\"{root}\")'", 'remove private case directory')

    return {'previous_installer': BASELINE, 'previous_requests': before, 'protected_paths': steps,
            'management_refusal': int(denied), 'route_id': pair['vless_route_id']}
