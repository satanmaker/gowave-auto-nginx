"""Independent lifecycle with a changed password and no initial login note."""
import json
import shlex

from . import aio, cascade_e2e, multi_node, panel_only, server_routing, topology
from .podman import Podman, wait_until
from .runner import RunContext, require

CASE_ID = 'PANEL-ACCESS-LIFECYCLE'

CHANGE = r'''set -Eeuo pipefail
cd /repo
python3 -B - <<'PY'
import os, secrets, subprocess
from modules.panel_credentials import NOTE, SERVICE, panel_settings, read_note, read_service
from modules.panel_access import LOCAL, verify_pair, GoWaveClient, records
origin, prefix = panel_settings(LOCAL)
(_, user, old), info = read_note(origin + (prefix.rstrip('/') + '/' if prefix else ''))
values, _ = read_service(origin)
password = secrets.token_urlsafe(27)
result = subprocess.run(['./gowave-server', 'rescue'], cwd='/opt/gowave', user='gowave', group='gowave',
                        extra_groups=[], umask=0o077, input=('2\n'+user+'\n'+password+'\n0\n').encode(),
                        capture_output=True, timeout=30, check=True)
assert b'updated successfully' in result.stdout and password != old
verify_pair(values)
admin = GoWaveClient()
admin.login(user, password)
assert {r['uuid'] for r in records(admin)} == {values[p+'_TOKEN_UUID'] for p in ('MANAGEMENT', 'SCOPED')}
assert os.path.samestat(info, NOTE.lstat())
NOTE.unlink()
PY'''

CHECK = r'''set -Eeuo pipefail
cd /repo
python3 -B - <<'PY'
import os
from modules.panel_credentials import NOTE, SERVICE, local_origin, read_service
from modules.panel_access import LOCAL, verify_pair
assert not os.path.lexists(NOTE)
origin = local_origin(SERVICE.parent/'state.json', LOCAL)
values, _ = read_service(origin)
print(len(verify_pair(values).list_nodes()))
PY'''


def lifecycle(context, distribution, panel_version):
    mode = context.topology
    child = RunContext(mode, context.artifact_dir / 'access', int(context.remaining()),
                       distribution=distribution, campaign_id=context.campaign_id)
    child.product_root = context.product_root
    child.harness_root = context.harness_root
    child.client_build_context = context.client_build_context
    child.environment.update(context.environment)
    podman = Podman(child)
    podman.register_cleanup()
    context.add_cleanup(child.run_cleanup)
    cls = {'aio': aio.AioProduct, 'panel-only': panel_only.PanelOnlyProduct,
           'multi-node': multi_node.MultiNodeProduct}[mode]
    product = cls(podman, distribution, panel_version=panel_version)
    product.install()
    panel = product.panel if mode == 'multi-node' else product
    host = panel.require_installed()
    steps = []

    def run(script, label, timeout=180):
        proc = panel.host_script(script, timeout=timeout)
        require(CASE_ID, proc.returncode == 0, f'{label} failed, exit {proc.returncode}')
        return proc.stdout

    def verify(label, count):
        require(CASE_ID, run(CHECK, label).strip() == str(count), f'wrong node count after {label}')
        steps.append(label)

    count = int(mode != 'panel-only')
    run(CHANGE, 'change password')
    verify('password', count)
    panel.reinstall(CASE_ID)
    verify('reinstall', count)
    try:
        rollback = json.loads(run(aio.channel_rollback_script(), 'rollback', 360))
        require(CASE_ID, rollback['returncode'] != 0 and rollback['journal']['state'] == 'ROLLED_BACK',
                'failed channel transition did not roll back')
    finally:
        run(aio.channel_rollback_cleanup_script(), 'rollback cleanup')
    verify('rollback', count)
    run('bash /repo/gowave-auto.sh channel dev', 'update', 300)
    verify('update', count)
    if mode == 'multi-node':
        product.add_node()
        count += 1
        verify('register', count)
        state = cascade_e2e._panel_state(product)
        entry = state['localNodeUuid']
        exit_id = next(n['uuid'] for n in state['nodes'] if n['uuid'] != entry)
        for action in (f'add --entry {entry} --exit {exit_id} --id access-test --no-recipients',
                       'reapply access-test', 'remove access-test'):
            verb = action.split()[0]
            run('bash /repo/gowave-auto.sh cascade ' + action + ' --yes', 'cascade ' + verb, 300)
            present = 'access-test' in cascade_e2e._panel_state(product).get('cascades', {})
            require(CASE_ID, present == (verb != 'remove'), 'unexpected Cascade state')
            verify('cascade-' + verb, count)
    if count:
        remote = mode == 'multi-node'
        selector = server_routing._discover_node_selector(panel.host_script, CASE_ID, want_local=not remote)
        ssh = ' --ssh-user root --ssh-port 22 --ssh-key /root/.ssh/id_ed25519' if remote else ''
        run('bash /repo/gowave-auto.sh routing set ' + shlex.quote(selector) + ' --preset RU --yes' + ssh,
            'routing', 300)
        verify('routing', count)

    def traffic():
        if not count:
            return
        panel._subscriptions = None
        panel.subscription_payloads(CASE_ID)
        target = host.node_name if remote else host.target_name

        def applied():
            res = podman.exec_bash(target, server_routing._live_routing_rules_script('RU'), check=False, timeout=30)
            if res.returncode:
                return False
            facts = json.loads(res.stdout)
            return all(facts[k] for k in ('domains_ok', 'ips_ok', 'no_foreign_preset', 'ads_block'))

        wait_until(applied, 120, 'RU rules at serving core', interval_seconds=3)
        if remote:
            facts = server_routing._wait_node_transfer(product, CASE_ID, *product.node_tuple())
        else:
            panel.wait_tunnel_ready(CASE_ID)
            facts = panel.transfer_facts(CASE_ID, 'REALITY', 'xray')
        expected = host.plan.data_node_ip if remote else host.plan.data_target_ip
        require(CASE_ID, facts['delivered'] and facts['request_id_match'] and facts['source_ip'] == str(expected),
                'real client delivery or egress did not match')
        steps.append('rules-and-transfer')

    traffic()
    archive = topology.BACKUP_STORE + '/service-access.tar.gz'
    for verb in ('backup', 'verify', 'restore'):
        run('bash /repo/assets/backup/gowave-backup.sh ' + verb + ' ' + shlex.quote(archive), verb, 300)
    verify('restore', count)
    traffic()
    require(CASE_ID, not child.run_cleanup(), 'isolated access topology cleanup failed')
    return {'verified_steps': steps, 'nodes': count, 'note_absent': True}
