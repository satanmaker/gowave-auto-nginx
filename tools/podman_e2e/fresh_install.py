"""Fresh interactive installation from the delivered runtime candidate."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import re
import secrets
import time

from . import aio, cascade_initial, distribution_cases, ingress, matrix, panel_only, target_image, terminal_driver, topology
from .podman import Podman
from .runner import CaseNotApplicable, RunContext, require

AIO_CASE_ID = 'AIO-INSTALL-WIZARD'
PANEL_ONLY_CASE_ID = 'PO-INSTALL-WIZARD'
PARTIAL_SUCCESS_CASE_ID = 'MN-PARTIAL-SUCCESS'
WIZARD_FLOW_CASE_ID = 'MN-WIZARD-FLOW'
NODE1_NAME = 'Remote Exit'
NODE2_NAME = 'Retry Exit'
LOCAL_NAME = 'Local Exit'
# The wizard prints the protocol pack menu and closes it with the default in
# brackets; the answer is the pack number.
PACK_PROMPT = r'Select protocol pack[\s\S]*?Your choice \[[1-4]\]: '
TEMP_PASSWORD_DROPIN = '/etc/ssh/sshd_config.d/00-e2e-password.conf'


def _withdraw_temporary_password(podman: Podman, container: str, case_id: str) -> None:
    result = podman.exec_bash(
        container,
        "set -Eeuo pipefail\n"
        f"rm -f {TEMP_PASSWORD_DROPIN}\n"
        "passwd -l root >/dev/null\n"
        "sshd -t\n"
        "if systemctl is-active --quiet ssh.service; then\n"
        "    systemctl reload ssh.service || systemctl restart ssh.service\n"
        "elif ! systemctl is-active --quiet ssh.socket; then\n"
        "    echo 'SSH service and socket are not active' >&2\n"
        "    exit 1\n"
        "fi\n"
        "port=$(sshd -T | awk '$1 == \"port\" { print $2; exit }')\n"
        "[[ -n \"$port\" ]]\n"
        "ready=0\n"
        "for _ in {1..100}; do\n"
        "    if (exec 3<>/dev/tcp/127.0.0.1/\"$port\") 2>/dev/null; then\n"
        "        ready=1\n"
        "        break\n"
        "    fi\n"
        "    sleep 0.1\n"
        "done\n"
        "(( ready ))\n",
        check=False, timeout=60,
    )
    require(case_id, result.returncode == 0, 'temporary password access could not be withdrawn')


def _require_password_access_removed(podman: Podman, container: str, case_id: str) -> None:
    check = podman.exec_bash(
        container,
        "set -Eeuo pipefail\n"
        f"[[ ! -e {TEMP_PASSWORD_DROPIN} ]]\n"
        "[[ $(passwd -S root | awk '{print $2}') == L ]]\n"
        "mode=$(sshd -T | awk 'tolower($1)==\"permitrootlogin\" {print tolower($2)}')\n"
        "[[ -n \"$mode\" && \"$mode\" != yes ]]\n"
        "systemctl is-active --quiet ssh.service || systemctl is-active --quiet ssh.socket\n",
        check=False, timeout=30,
    )
    require(case_id, check.returncode == 0,
            'temporary root password access remains usable after the wizard')


def _withdraw_prepared_passwords(podman: Podman, host, case_id: str) -> None:
    containers = list(getattr(host, 'temporary_password_containers', ()))
    host.temporary_password_containers = []
    first_error = None
    for container in containers:
        try:
            _withdraw_temporary_password(podman, container, case_id)
        except Exception as error:
            if first_error is None:
                first_error = error
    if first_error is not None:
        raise first_error


def wizard_panel(podman, host, product, delivery):
    case_id = PANEL_ONLY_CASE_ID
    failure = None
    try:
        fingerprint, password = cascade_initial.prepare_ssh(host)
        prompt = terminal_driver.Prompt
        prompts = [
            prompt('language', r'Select language / Выберите язык \[en/ru\]: ', 'en'),
            prompt('deployment', r'Select deployment scheme[^\n]*\n(?:[^\n]*\n)+?> ', '2'),
            prompt('panel', r'Panel domain \([^\n]*\): ', host.panel_domain),
            prompt('cover-sni', r'REALITY domain \(SNI;[^\n]*\): ', host.reality_domain),
            prompt('email', r"Email for Let's Encrypt notices \(not the Panel login\): ", host.admin_email),
            prompt('remote-count', r'How many remote nodes should be onboarded\? ', '1'),
            prompt('remote', r'Node 1 primary domain \([^\n]*\): ', host.node_domain),
            prompt('duplicate-remote-reality', r'Node 1 REALITY domain \(the REALITY SNI\): ', host.reality_domain),
            prompt('correct-remote-reality',
                   rf'{re.escape(host.reality_domain)} is already used by [^\n]+ in this plan\.\s*'
                   r'Node 1 REALITY domain \(the REALITY SNI\): ', host.node_reality_domain),
            prompt('node1-protocol-pack', PACK_PROMPT, '1'),
            prompt('remote-routing', r'Choose 1-4 or preset \[current: off\]: ', 'off'),
            prompt('shared-domain', r'Do all servers share one registered domain\? \[y/N\]: ', 'n'),
            prompt('client-routing', r'Choose 1-3 \[1\]: ', '1'),
            prompt('apply', r'Choose an action: ', '1'),
            prompt('ssh-fingerprint', r'Type the confirmed fingerprint in full \(Ctrl\+C to cancel\): ',
                   fingerprint, timeout_seconds=600),
            prompt('ssh-password', r'SSH password for [^\n]*: ', password, secret=True),
            prompt('remote-country', r'(?:Enter the two-letter code of its exit country|Press Enter to confirm, or type a two-letter country code): ',
                   'DE', timeout_seconds=180),
            prompt('remote-name', r'Node name in the Panel and subscriptions \([^\n]*\): ', NODE1_NAME),
        ]
        case_id = PANEL_ONLY_CASE_ID
        product.outcome, steps = _run_wizard(host, delivery['entrypoint'], prompts, case_id,
                                             expected_code=0)
        for question, count in (('Select deployment scheme', 1), ('Panel domain (', 1),
                                ('Node 1 primary domain (', 1), ('Node 1 REALITY domain (', 2)):
            require(case_id, product.outcome.stdout.count(question) == count,
                    f'correcting the duplicate domain changed the number of questions for {question}')
        versions = product.require_panel_version()
        surface = aio.panel_probe(product, case_id, 'surface')
        login = surface['login']['status']
        inventory = surface['surface']
        nodes = inventory['nodes']
        require(case_id, login == 200 and nodes['status'] == 200 and nodes['count'] == 1,
                'administrator login did not expose exactly one registered remote node')
        node_uuid = nodes['uuids'].get(NODE1_NAME)
        require(case_id, bool(node_uuid) and nodes['endpoints'] == [f'{host.plan.node_ip}:3002'],
                'Panel did not retain the node name with spaces and the resolved SSH address')
        require(case_id, f'registered and verified in the Panel (uuid {node_uuid})' in product.outcome.stdout,
                'the wizard did not report the same node UUID as the Panel')
        require(case_id, inventory['default_user']['status'] == 200,
                'the default-user was not returned by the real Panel')
        require(case_id, 'local-protocol-pack' not in steps,
                'the Panel-only wizard asked a local protocol-pack question')
        state = _state_document(podman, host, case_id)
        state_nodes = [entry for entry in (state.get('nodes') or []) if isinstance(entry, dict)]
        require(case_id, len(state_nodes) == 1
                and state_nodes[0].get('protocolPack') == 1
                and state_nodes[0].get('uuid') == node_uuid,
                'the Panel-only state did not record the remote node pack 1 against its UUID')
        host_shape = panel_only.case_host_shape(product)
        _require_revocation(podman, host.node_name, case_id)
        _require_password_access_removed(podman, host.node_name, case_id)
        product.case_topology = matrix.MULTI_NODE
        _refresh_subscriptions(product, case_id)
        core = _read_core(podman, host.node_name, case_id)
        transfers = []
        for inbound, client in matrix.tuples(product.matrix, 1):
            facts = _matrix_transfer(product, inbound, client, node='node', deployed_core=core)
            transfers.append({key: facts[key] for key in ('client', 'inbound', 'status', 'source_ip')})
        return {'delivery': delivery, 'prompts': steps, 'versions': versions, 'login_status': login,
                'node_count': nodes['count'], 'node_uuid': node_uuid, 'resolved_ssh_endpoint': nodes['endpoints'][0],
                'traffic_listeners': host_shape['traffic_listeners'],
                'udp_443_listeners': host_shape['udp_443_listeners'], 'temporary_access_revoked': True,
                'transfers': transfers}
    except BaseException as error:
        failure = error
        raise
    finally:
        try:
            _withdraw_prepared_passwords(podman, host, case_id)
        except Exception:
            if failure is None:
                raise


def wizard_partial(isolated, podman, host, product, delivery, distribution, panel_version):
    case_id = PARTIAL_SUCCESS_CASE_ID
    failure = None
    try:
        fingerprint, password = cascade_initial.prepare_ssh(host)
        failed_container = isolated.resource_name('node-refused')
        failed_domains = (topology.NODE2_DOMAIN, topology.NODE2_REALITY_DOMAIN)
        failed_address = host.plan.second_node_ip
        if not hasattr(host, 'remote2'):
            host.start_secondary_node(failed_container, failed_address, failed_domains)
            target_image.assert_clean(podman, failed_container)
            host.add_dns_records({domain: {'A': [failed_address]} for domain in failed_domains})
        else:
            host.remote2.run('set -eu; test ! -e /opt/gowave; test ! -e /opt/gowave-node; '
                             'test ! -e /etc/nginx; test ! -e /usr/local/bin/xray').check_returncode()
        wrong_fingerprint, _ = cascade_initial.prepare_ssh(host, container=failed_container)
        require(case_id, wrong_fingerprint != fingerprint,
                'duplicate host keys would not exercise the refusal')
        prompt = terminal_driver.Prompt
        prompts = [
            prompt('language', r'Select language / Выберите язык \[en/ru\]: ', 'en'),
            prompt('deployment', r'Select deployment scheme[^\n]*\n(?:[^\n]*\n)+?> ', '2'),
            prompt('panel', r'Panel domain \([^\n]*\): ', host.panel_domain),
            prompt('cover-sni', r'REALITY domain \(SNI;[^\n]*\): ', host.reality_domain),
            prompt('email', r"Email for Let's Encrypt notices \(not the Panel login\): ", host.admin_email),
            prompt('remote-count', r'How many remote nodes should be onboarded\? ', '2'),
            prompt('remote', r'Node 1 primary domain \([^\n]*\): ', host.node_domain),
            prompt('duplicate-remote-reality', r'Node 1 REALITY domain \(the REALITY SNI\): ', host.reality_domain),
            prompt('correct-remote-reality',
                   rf'{re.escape(host.reality_domain)} is already used by [^\n]+ in this plan\.\s*'
                   r'Node 1 REALITY domain \(the REALITY SNI\): ', host.node_reality_domain),
            prompt('node1-protocol-pack', PACK_PROMPT, '1'),
            prompt('remote-routing', r'Choose 1-4 or preset \[current: off\]: ', 'off'),
            prompt('second-domain', r'Node 2 primary domain \([^\n]*\): ', failed_domains[0]),
            prompt('second-reality', r'Node 2 REALITY domain \(the REALITY SNI\): ', failed_domains[1]),
            prompt('node2-protocol-pack', PACK_PROMPT, '1'),
            prompt('second-routing', r'Choose 1-4 or preset \[current: off\]: ', 'off'),
            prompt('shared-domain', r'Do all servers share one registered domain\? \[y/N\]: ', 'n'),
            prompt('client-routing', r'Choose 1-3 \[1\]: ', '1'),
            prompt('cascade', r'Configure Cascade routing between nodes now\? \[y/N\]: ', 'n'),
            prompt('apply', r'Choose an action: ', '1'),
            prompt('ssh-fingerprint', r'Type the confirmed fingerprint in full \(Ctrl\+C to cancel\): ',
                   fingerprint, timeout_seconds=600),
            prompt('ssh-password', r'SSH password for [^\n]*: ', password, secret=True),
            prompt('remote-country', r'(?:Enter the two-letter code of its exit country|Press Enter to confirm, or type a two-letter country code): ',
                   'DE', timeout_seconds=180),
            prompt('remote-name', r'Node name in the Panel and subscriptions \([^\n]*\): ', NODE1_NAME),
            prompt('refused-fingerprint', r'Type the confirmed fingerprint in full \(Ctrl\+C to cancel\): ',
                   fingerprint, timeout_seconds=600),
            prompt('skip-retry', r'Some nodes failed\. Select a node to retry, or skip:\s*'
                   rf'1\) {re.escape(failed_domains[0])}\s*2\) Skip retry for all failed nodes\s*Choice: ', '2'),
        ]
        product.outcome, steps = _run_wizard(host, delivery['entrypoint'], prompts, case_id,
                                             expected_code=2)
        output = product.outcome.stdout
        status = product.outcome.returncode
        failed_reason = f'The fingerprint does not match; refusing to authorise a key on {failed_domains[0]}.'
        require(case_id, status == 2, f'the partial install exited {status}, expected the partial-success code 2')
        require(case_id, failed_reason in output,
                'the declined fingerprint did not stop authorization on the second host')
        require(case_id, '=== Node Onboarding Summary ===' in output,
                'the partial run did not print the per-node summary')
        require(case_id, f'{failed_domains[0]}: failed (phase: confirm_fingerprint, reason: {failed_reason}' in output,
                'the failed node summary did not carry its target, phase and reason')
        require(case_id, 'Registered and verified in the Panel: 1 of 2.' in output,
                'the batch did not disclose exactly one successful registration')
        require(case_id, output.count('SSH password for ') == 1,
                'password was requested for a host whose fingerprint was declined')
        require(case_id, password not in output, 'password leaked to the terminal transcript')
        require(case_id, 'BEGIN OPENSSH PRIVATE KEY' not in output,
                'private key material leaked to the terminal transcript')
        _require_revocation(podman, failed_container, case_id)
        _require_password_access_removed(podman, failed_container, case_id)
        _require_panel_temp_clean(podman, host, case_id)
        view = _panel_view(podman, distribution, panel_version, host, case_id, product.outcome)
        versions = view.require_panel_version()
        surface, nodes = _panel_nodes(view, case_id, [NODE1_NAME], 'after partial success')
        node_uuid = nodes['uuids'][NODE1_NAME]
        require(case_id, nodes['connected'].get(NODE1_NAME) is True,
                'the successful sibling is not connected in the Panel')
        require(case_id, NODE1_NAME in output and f'{host.node_domain}: registered and verified in the Panel (uuid {node_uuid})' in output,
                'the successful name, SSH domain or UUID did not match the Panel')
        require(case_id, nodes['endpoints'] == [f'{host.plan.node_ip}:3002'],
                'Panel did not retain the resolved SSH address of the successful node')
        state = _state_document(podman, host, case_id)
        state_nodes = [entry for entry in (state.get('nodes') or []) if isinstance(entry, dict)]
        require(case_id, len(state_nodes) == 1
                and state_nodes[0].get('name') == NODE1_NAME
                and state_nodes[0].get('uuid') == node_uuid
                and state_nodes[0].get('nodeDomain') == host.node_domain
                and state_nodes[0].get('realityDomain') == host.node_reality_domain
                and state_nodes[0].get('protocolPack') == 1,
                'the deployment state did not retain the successful node, its name, pack and SSH domain')
        require(case_id, failed_domains[0] not in nodes['names']
                and failed_domains[0] not in [entry.get('name') for entry in state_nodes],
                'the failed node was recorded as registered')
        _require_revocation(podman, host.node_name, case_id)
        _require_password_access_removed(podman, host.node_name, case_id)
        core = _read_core(podman, host.node_name, case_id)
        _refresh_subscriptions(view, case_id)
        receipts = []
        for inbound, client in matrix.tuples(view.matrix, 1):
            fact = _matrix_transfer(view, inbound, client, node='node', deployed_core=core)
            receipts.append({key: fact[key] for key in ('client', 'inbound', 'status', 'source_ip')})
        return {'delivery': delivery, 'prompts': steps, 'versions': versions,
                'exit': status, 'partial_success_exit_code': status,
                'failed_node': failed_domains[0], 'failed_phase': 'confirm_fingerprint',
                'failed_reason': failed_reason,
                'summary': 'Registered and verified in the Panel: 1 of 2.',
                'successful_sibling': NODE1_NAME, 'successful_sibling_connected': True,
                'panel_node_names': list(nodes['names']), 'node_uuid': node_uuid,
                'uuids_after_partial': {NODE1_NAME: node_uuid}, 'ssh_domain': host.node_domain,
                'selective_retry_named_only_the_failed_node': True,
                'temporary_access_revoked': True, 'no_secret_leak': True,
                'transfers': receipts}
    except BaseException as error:
        failure = error
        raise
    finally:
        try:
            _withdraw_prepared_passwords(podman, host, case_id)
        except Exception:
            if failure is None:
                raise


def wizard_flow(podman, host, delivery, distribution, panel_version):
    case_id = WIZARD_FLOW_CASE_ID
    failure = None
    try:
        fingerprint1, password1 = cascade_initial.prepare_ssh(host)
        fingerprint2, password2 = cascade_initial.prepare_ssh(host, container=host.node2_name)
        require(case_id, fingerprint1 != fingerprint2,
                'the two planned hosts share a host key, so their fingerprints do not tell them apart')
        broken_password = secrets.token_urlsafe(32)
        podman.exec_bash(
            host.node2_name, 'chpasswd', input_text=f'root:{broken_password}\n', timeout=30,
        )

        prompt = terminal_driver.Prompt
        country = (
            r'(?:Enter the two-letter code of its exit country|'
            r'Press Enter to confirm, or type a two-letter country code): '
        )
        prompts = [
            prompt('language', r'Select language / Выберите язык \[en/ru\]: ', 'en'),
            prompt('menu-install', r'Select option \[0-9/i/r/d/c/n/x\]: ', '2'),
            prompt('deployment', r'Select deployment scheme[^\n]*\n(?:[^\n]*\n)+?> ', '3'),
            prompt('panel', r'Panel domain \([^\n]*\): ', host.panel_domain),
            prompt('local-reality', r'REALITY domain \(SNI;[^\n]*\): ', host.reality_domain),
            prompt('local-protocol-pack', PACK_PROMPT, '1'),
            prompt('cover', r'Cover domain (?:\[[^\n]*\]|\([^\n]*\)): ', topology.COVER_DOMAIN),
            prompt('email', r"Email for Let's Encrypt notices \(not the Panel login\): ", host.admin_email),
            prompt('local-routing', r'Choose 1-4 or preset \[current: off\]: ', 'off'),
            prompt('remote-count', r'How many remote nodes should be onboarded\? ', '2'),
            prompt('node1-domain', r'Node 1 primary domain \([^\n]*\): ', host.node_domain),
            prompt('node1-reality', r'Node 1 REALITY domain \(the REALITY SNI\): ', host.node_reality_domain),
            prompt('node1-protocol-pack', PACK_PROMPT, '3'),
            prompt('node1-routing', r'Choose 1-4 or preset \[current: off\]: ', 'off'),
            prompt('node2-domain', r'Node 2 primary domain \([^\n]*\): ', host.node2_domain),
            prompt('node2-duplicate-reality', r'Node 2 REALITY domain \(the REALITY SNI\): ',
                   host.node_reality_domain),
            prompt('node2-correct-reality',
                   rf'{re.escape(host.node_reality_domain)} is already used by [^\n]+ in this plan\.\s*'
                   r'Node 2 REALITY domain \(the REALITY SNI\): ', host.node2_reality_domain),
            prompt('node2-protocol-pack', PACK_PROMPT, '1'),
            prompt('node2-routing', r'Choose 1-4 or preset \[current: off\]: ', 'off'),
            prompt('shared-domain', r'Do all servers share one registered domain\? \[y/N\]: ', 'n'),
            prompt('client-routing', r'Choose 1-3 \[1\]: ', '1'),
            prompt('cascade', r'Configure Cascade routing between nodes now\? \[y/N\]: ', 'n'),
            prompt('apply', r'Choose an action: ', '1'),
            prompt('local-country', country, 'NL', timeout_seconds=600),
            prompt('local-name', r'Node name in the Panel and subscriptions \([^\n]*\): ', LOCAL_NAME),
            prompt('node1-fingerprint', r'Type the confirmed fingerprint in full \(Ctrl\+C to cancel\): ',
                   fingerprint1, timeout_seconds=600),
            prompt('node1-password', r'SSH password for [^\n]*: ', password1, secret=True),
            prompt('node1-country', country, 'DE', timeout_seconds=180),
            prompt('node1-name', r'Node name in the Panel and subscriptions \([^\n]*\): ', NODE1_NAME),
            prompt('node2-fingerprint', r'Type the confirmed fingerprint in full \(Ctrl\+C to cancel\): ',
                   fingerprint2, timeout_seconds=600),
            prompt('node2-password', r'SSH password for [^\n]*: ', password2, secret=True),
            prompt('retry-offer', r'Some nodes failed\. Select a node to retry, or skip:\s*'
                   rf'1\) {re.escape(host.node2_domain)}\s*2\) Skip retry for all failed nodes\s*Choice: ',
                   '1', timeout_seconds=600),
            prompt('retry-confirm', rf'Retry onboarding for {re.escape(host.node2_domain)} now\? \[y/N\]: ', 'y'),
            prompt('retry-fingerprint', r'Type the confirmed fingerprint in full \(Ctrl\+C to cancel\): ',
                   fingerprint2, timeout_seconds=600),
            prompt('retry-password', r'SSH password for [^\n]*: ', password2, secret=True),
            prompt('retry-country', country, 'DE', timeout_seconds=180),
            prompt('retry-name', r'Node name in the Panel and subscriptions \([^\n]*\): ', NODE2_NAME),
            prompt('menu-return', r'Press Enter to return to the menu: ', '', timeout_seconds=1800),
            prompt('menu-exit', r'Select option \[0-9/i/r/d/c/n/x\]: ', '0', timeout_seconds=300),
        ]
        observed = {}

        def before_send(current, terminal):
            if current.name == 'node1-fingerprint':
                before_view = _panel_view(podman, distribution, panel_version, host, case_id)
                surface_before, nodes_before = _panel_nodes(
                    before_view, case_id, [LOCAL_NAME], 'before remote onboarding',
                )
                local_uuid = nodes_before['uuids'][LOCAL_NAME]
                state_before = _state_document(podman, host, case_id)
                state_before_nodes = [
                    entry for entry in (state_before.get('nodes') or []) if isinstance(entry, dict)
                ]
                require(case_id, len(state_before_nodes) == 1
                        and state_before_nodes[0].get('name') == LOCAL_NAME
                        and state_before_nodes[0].get('uuid') == local_uuid,
                        'the deployment state before remote onboarding does not match the Panel')
                core_local = _read_core(podman, host.target_name, case_id)
                _refresh_subscriptions(before_view, case_id)
                previous_before = [_reality_transfer(before_view, 'xray', 'panel', core_local)]
                observed.update({
                    'local_uuid': local_uuid,
                    'core_local': core_local,
                    'uuids_before': {LOCAL_NAME: local_uuid},
                    'previous_before': previous_before, 'saved_view': before_view,
                })
                return
            if current.name != 'retry-offer':
                return
            transcript = terminal.transcript()
            failed_reason = (
                f'Could not install the expiry timer on {host.plan.second_node_ip}; no key was authorised.'
            )
            require(case_id, 'Registered and verified in the Panel: 1 of 2.' in transcript,
                    'the first pass did not disclose the partial-success tally')
            require(case_id,
                    f'{host.node2_domain}: failed (phase: authorise, reason: {failed_reason})' in transcript,
                    'the failed node summary did not carry its target, phase and reason')
            require(case_id, f'1) {host.node2_domain}' in transcript
                    and f'1) {host.node_domain}' not in transcript,
                    'the retry list did not contain only the failed node')
            observed['failed_reason'] = failed_reason

            local_uuid = observed['local_uuid']
            core_local = observed['core_local']
            partial_view = _panel_view(podman, distribution, panel_version, host, case_id)
            surface_partial, nodes_partial = _panel_nodes(
                partial_view, case_id, [LOCAL_NAME, NODE1_NAME], 'after partial success',
            )
            host.ingress_roles.add('node')
            require(case_id, nodes_partial['uuids'][LOCAL_NAME] == local_uuid,
                    'the previously registered node changed UUID after the partial batch')
            node1_uuid = nodes_partial['uuids'][NODE1_NAME]
            require(case_id, host.node2_domain not in nodes_partial['names'],
                    'the failed node was already listed in the Panel after partial success')
            state_partial = _state_document(podman, host, case_id)
            state_partial_nodes = {
                entry.get('name'): entry for entry in (state_partial.get('nodes') or [])
                if isinstance(entry, dict)
            }
            require(case_id, set(state_partial_nodes) == {LOCAL_NAME, NODE1_NAME},
                    f'the state after partial success holds {sorted(state_partial_nodes)!r}')
            node1_entry = state_partial_nodes[NODE1_NAME]
            require(case_id, node1_entry.get('uuid') == node1_uuid
                    and node1_entry.get('nodeDomain') == host.node_domain
                    and node1_entry.get('realityDomain') == host.node_reality_domain,
                    'the successful new node did not keep its UUID and SSH domain in state')
            require(case_id, state_partial_nodes[LOCAL_NAME].get('uuid') == local_uuid,
                    'the previously registered node changed UUID in state after the partial batch')
            _require_revocation(podman, host.node_name, case_id)
            _require_revocation(podman, host.node2_name, case_id)
            _require_panel_temp_clean(podman, host, case_id)

            core_node1 = _read_core(podman, host.node_name, case_id)
            _refresh_subscriptions(partial_view, case_id)
            previous_after_partial = [_reality_transfer(observed['saved_view'], 'xray', 'panel', core_local),
                                      _reality_transfer(partial_view, 'xray', 'panel', core_local)]
            new_after_partial = [
                _reality_transfer(partial_view, 'xray', 'node', core_node1),
                _reality_transfer(partial_view, 'mihomo', 'node', core_node1),
            ]
            observed.update({
                'uuids_after_partial': {LOCAL_NAME: local_uuid, NODE1_NAME: node1_uuid},
                'node1_uuid': node1_uuid,
                'core_node1': core_node1,
                'panel_names_after_partial': list(nodes_partial['names']),
                'previous_after_partial': previous_after_partial,
                'new_after_partial': new_after_partial,
            })
            # The external cause is fixed while the retry offer waits for its answer.
            podman.exec_bash(
                host.node2_name, 'chpasswd', input_text=f'root:{password2}\n', timeout=30,
            )

        outcome, steps = _run_wizard(
            host, delivery['entrypoint'], prompts, case_id,
            before_send=before_send, expected_code=0, arguments=(), driver_timeout=2400.0,
        )
        output = outcome.stdout
        require(case_id, outcome.returncode == 0,
                f'the composed wizard exited {outcome.returncode}, expected 0')
        require(case_id, 'GoWave Auto NGINX Installation Complete' in output,
                'the composed wizard did not finish with the completion banner')
        require(case_id, f'Retry succeeded: {host.node2_domain}' in output,
                'the retry of the failed node did not succeed')
        require(case_id, 'Registered and verified in the Panel: 2 of 2.' in output,
                'the final summary did not count both new nodes')
        require(case_id, 'The action exited with status' not in output,
                'the menu reported a failed action after the retry')
        require(case_id, 'Select option [0-9/i/r/d/c/n/x]: ' in output
                and 'GoWave Auto NGINX Manager' in output,
                'the wizard did not return to the menu after the retry')
        for question, expected in (
            ('Select deployment scheme', 1), ('Panel domain (', 1),
            ('REALITY domain (SNI;', 1), ('Cover domain', 1),
            ('Node 1 primary domain (', 1), ('Node 1 REALITY domain (', 1),
            ('Node 2 primary domain (', 1), ('Node 2 REALITY domain (', 2),
        ):
            require(case_id, output.count(question) == expected,
                    f'the duplicate cover-domain correction changed the count of {question!r} to '
                    f'{output.count(question)} instead of {expected}')
        require(case_id, output.count('SSH password for ') == 3,
                'the two new nodes did not each authenticate over SSH exactly as expected')
        require(case_id, password1 not in output and password2 not in output
                and 'BEGIN OPENSSH PRIVATE KEY' not in output,
                'a secret leaked to the terminal transcript')
        _require_revocation(podman, host.node_name, case_id)
        _require_revocation(podman, host.node2_name, case_id)
        _require_password_access_removed(podman, host.node_name, case_id)
        _require_password_access_removed(podman, host.node2_name, case_id)
        _require_panel_temp_clean(podman, host, case_id)

        local_uuid = observed['local_uuid']
        core_local = observed['core_local']
        final_view = _panel_view(podman, distribution, panel_version, host, case_id, outcome)
        versions = final_view.require_panel_version()
        surface_after, nodes_after = _panel_nodes(
            final_view, case_id, [LOCAL_NAME, NODE1_NAME, NODE2_NAME], 'after retry',
        )
        host.ingress_roles.add('node2')
        require(case_id, nodes_after['uuids'][LOCAL_NAME] == local_uuid,
                'the previously registered node changed UUID after the retry')
        require(case_id, nodes_after['uuids'][NODE1_NAME] == observed['node1_uuid'],
                'the successful new node changed UUID after the retry')
        node2_uuid = nodes_after['uuids'][NODE2_NAME]
        require(case_id, bool(node2_uuid),
                'the retried node has no UUID in the Panel')
        require(case_id, len(set(nodes_after['uuids'].values())) == 3,
                'the Panel node list contains duplicate UUIDs')
        state_after = _state_document(podman, host, case_id)
        state_after_nodes = [entry for entry in (state_after.get('nodes') or []) if isinstance(entry, dict)]
        state_after_by_name = {entry.get('name'): entry for entry in state_after_nodes}
        require(case_id, len(state_after_nodes) == 3 and set(state_after_by_name) ==
                {LOCAL_NAME, NODE1_NAME, NODE2_NAME},
                f'the final state holds {sorted(state_after_by_name)!r}')
        node2_entry = state_after_by_name[NODE2_NAME]
        require(case_id, node2_entry.get('uuid') == node2_uuid
                and node2_entry.get('nodeDomain') == host.node2_domain
                and node2_entry.get('realityDomain') == host.node2_reality_domain,
                'the retried node did not keep its UUID and SSH domain in state')
        require(case_id, state_after_by_name[LOCAL_NAME].get('uuid') == local_uuid
                and state_after_by_name[NODE1_NAME].get('uuid') == observed['node1_uuid'],
                'an earlier node changed UUID in state after the retry')
        require(case_id, state_after_by_name[LOCAL_NAME].get('protocolPack') == 1
                and state_after_by_name[NODE1_NAME].get('protocolPack') == 3
                and state_after_by_name[NODE2_NAME].get('protocolPack') == 1,
                'the state did not keep each planned node protocol pack (1, 3, 1): '
                + repr({name: entry.get('protocolPack') for name, entry in state_after_by_name.items()}))

        core_node2 = _read_core(podman, host.node2_name, case_id)
        _refresh_subscriptions(final_view, case_id)
        previous_after_retry = [_reality_transfer(observed['saved_view'], 'xray', 'panel', core_local),
                                _reality_transfer(final_view, 'xray', 'panel', core_local)]
        node1_after_retry = [_reality_transfer(final_view, 'xray', 'node', observed['core_node1'])]
        node2_after_retry = [
            _reality_transfer(final_view, 'xray', 'node2', core_node2),
            _reality_transfer(final_view, 'mihomo', 'node2', core_node2),
        ]
        return {
            'delivery': delivery, 'prompts': steps, 'versions': versions, 'exit': outcome.returncode,
            'uuids_before': observed['uuids_before'],
            'uuids_after_partial': observed['uuids_after_partial'],
            'uuids_after_retry': {
                LOCAL_NAME: local_uuid, NODE1_NAME: observed['node1_uuid'], NODE2_NAME: node2_uuid,
            },
            'previous_node': LOCAL_NAME, 'previous_uuid_preserved': True,
            'node1_name': NODE1_NAME, 'node1_uuid': observed['node1_uuid'],
            'node2_name': NODE2_NAME, 'node2_uuid': node2_uuid,
            'duplicate_cover_question_repeated': output.count('Node 2 REALITY domain ('),
            'earlier_questions_unchanged': True,
            'partial_summary': 'Registered and verified in the Panel: 1 of 2.',
            'failed_phase': 'authorise', 'failed_reason': observed['failed_reason'],
            'retry_only_failed_node': True, 'retry_succeeded': True,
            'returned_to_menu': True,
            'panel_names_after_partial': observed['panel_names_after_partial'],
            'panel_names_after_retry': list(nodes_after['names']),
            'no_duplicate_nodes': True,
            'ssh_domains': [host.node_domain, host.node2_domain],
            'names_with_spaces': [NODE1_NAME, NODE2_NAME],
            'previous_traffic_before': observed['previous_before'],
            'previous_traffic_after_partial': observed['previous_after_partial'],
            'new_traffic_after_partial': observed['new_after_partial'],
            'previous_traffic_after_retry': previous_after_retry,
            'node1_traffic_after_retry': node1_after_retry,
            'node2_traffic_after_retry': node2_after_retry,
            'temporary_access_revoked': True, 'no_secret_leak': True,
        }
    except BaseException as error:
        failure = error
        raise
    finally:
        try:
            _withdraw_prepared_passwords(podman, host, case_id)
        except Exception:
            if failure is None:
                raise


class ComposedWizardTopology(topology.MultiNodeTopology):
    """The Multi-Node contour plus the second clean host the composed plan adds."""

    node2_domain = topology.NODE2_DOMAIN
    node2_reality_domain = topology.NODE2_REALITY_DOMAIN

    def __post_init__(self) -> None:
        super().__post_init__()
        self.node2_name = self.context.resource_name('node-second')
        # Only a host the product has already provisioned can carry a capture:
        # before onboarding the extra hosts are clean and have no python3.
        self.ingress_roles = {'panel'}

    def zone(self) -> dict:
        data = super().zone()
        records = data['records']
        records[self.node2_domain] = {'A': [self.plan.second_node_ip]}
        records[self.node2_reality_domain] = {'A': [self.plan.second_node_ip]}
        return data

    def engine_hosts(self) -> dict:
        hosts = super().engine_hosts()
        hosts[self.node2_domain] = str(self.plan.second_node_ip)
        hosts[self.node2_reality_domain] = str(self.plan.second_node_ip)
        return hosts

    def echo_allow_sources(self) -> list:
        return super().echo_allow_sources() + [str(self.plan.data_second_node_ip)]

    def node_names(self, node: str = '') -> dict:
        if node == 'node2':
            return {
                'dial': self.node2_domain,
                'reality': self.node2_reality_domain,
                'vision': '',
            }
        return super().node_names(node)

    def node_data_ip(self, node: str = '') -> str:
        if node == 'node2':
            return str(self.plan.data_second_node_ip)
        return super().node_data_ip(node)

    def ingress_hosts(self) -> list:
        hosts = [ingress.Host(role='panel', container=self.target_name, name=self.panel_domain)]
        if 'node' in self.ingress_roles:
            hosts.append(ingress.Host(role='node', container=self.node_name, name=self.node_domain))
        if 'node2' in self.ingress_roles:
            hosts.append(ingress.Host(role='node2', container=self.node2_name, name=self.node2_domain))
        return hosts

    def ingress_role(self, node: str = '') -> str:
        if node == 'node2':
            return 'node2'
        return super().ingress_role(node)

    def start_second_node(self) -> dict:
        info = self.start_secondary_node(
            self.node2_name, self.plan.second_node_ip,
            (self.node2_domain, self.node2_reality_domain),
        )
        self.podman.network_connect(
            self.node2_name, self.data_network, ip=self.plan.data_second_node_ip,
        )
        return info


def _panel_view(podman: Podman, distribution: str, panel_version, host, case_id: str,
                outcome=None):
    """A read-only product view of a host whose install outcome is already known.

    Partial success is not a full success: the outcome keeps its real return code
    and this view only lets the verification read the Panel that is already
    serving instead of pretending the install exited 0.
    """
    view = panel_only.PanelOnlyProduct(podman, distribution, panel_version=panel_version)
    view.host = host
    view.outcome = outcome
    view.case_topology = matrix.MULTI_NODE
    view.install_case_id = case_id
    view.require_installed = lambda: host
    return view


def _panel_nodes(view, case_id: str, expected_names: list, stage: str) -> tuple:
    surface = aio.panel_probe(view, case_id, 'surface')
    nodes = surface['surface']['nodes']
    names = list(nodes['names'])
    require(
        case_id,
        surface['login']['status'] == 200 and nodes['status'] == 200,
        f'{stage}: Panel did not answer the authenticated node list',
    )
    require(
        case_id,
        nodes['count'] == len(expected_names) and sorted(names) == sorted(expected_names),
        f'{stage}: Panel node list is {names!r}, expected {sorted(expected_names)!r}',
    )
    require(
        case_id,
        len(names) == len(set(names)),
        f'{stage}: Panel node list contains duplicate names: {names!r}',
    )
    uuids = dict(nodes['uuids'])
    require(
        case_id,
        len(uuids) == len(expected_names)
        and all(uuids.get(name) for name in expected_names)
        and len(set(uuids.values())) == len(uuids),
        f'{stage}: Panel node UUIDs are missing or duplicated: {uuids!r}',
    )
    return surface, nodes


def _state_document(podman: Podman, host, case_id: str) -> dict:
    result = podman.exec_bash(
        host.target_name,
        'cat /var/lib/gowave-auto-nginx/state.json',
        check=False, timeout=30,
    )
    require(case_id, result.returncode == 0, 'could not read the deployment state on the Panel')
    try:
        return json.loads(result.stdout or '{}')
    except json.JSONDecodeError as error:
        require(case_id, False, f'the deployment state is not valid JSON: {error}')
        return {}


def _read_core(podman: Podman, container: str, case_id: str) -> str:
    result = podman.exec(container, ['/opt/gowave-node/rw-core', 'version'], timeout=30)
    core = aio.version_token(result.stdout or '')
    require(case_id, bool(core), f'could not read the deployed Xray core on {container}')
    return core


def _refresh_subscriptions(view, case_id: str) -> None:
    view._subscriptions = None
    view._subscription_error = ''
    host = view.require_installed()
    if hasattr(host, 'fetch_subscription'):
        host.fetch_subscription(host, view)
    view.subscription_payloads(case_id)
    view.wait_tunnel_ready(case_id)


def _matrix_transfer(view, inbound, client, *, node="", deployed_core=""):
    deadline = time.monotonic() + 25.0
    while True:
        try:
            return aio.case_data_plane(
                view, inbound, client, node=node, deployed_core=deployed_core,
            )
        except AssertionError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(2.0)


def _reality_transfer(view, client: str, node: str, core: str) -> dict:
    inbound = matrix.inbound(view.matrix, 'REALITY')
    facts = _matrix_transfer(view, inbound, client, node=node, deployed_core=core)
    return {key: facts.get(key) for key in ('inbound', 'client', 'status', 'server', 'sni', 'source_ip')}


def _require_panel_temp_clean(podman: Podman, host, case_id: str) -> None:
    result = podman.exec_bash(
        host.target_name,
        "shopt -s nullglob\n"
        "leftovers=(/tmp/gowave-wizard-ssh.* /tmp/gowave-stage-time.*)\n"
        "(( ${#leftovers[@]} == 0 ))\n",
        check=False, timeout=30,
    )
    require(case_id, result.returncode == 0,
            'temporary SSH keys or stage files remained on the Panel host')


def install_aio(context: RunContext, distribution: str, panel_version: str | None) -> dict:
    if context.environment.get('product') is None:
        raise CaseNotApplicable('source-tree run has no verified runtime archive to deliver')

    def install_pack(protocol_pack: int) -> tuple[str, dict]:
        mode = f'pack-{protocol_pack}'
        isolated = RunContext('aio', context.artifact_dir / mode, int(context.remaining()),
                              distribution=distribution, campaign_id=context.campaign_id)
        isolated.product_root = context.product_root
        isolated.harness_root = context.harness_root
        isolated.client_build_context = context.client_build_context
        isolated.environment['product'] = context.environment['product']
        podman = Podman(isolated)
        podman.register_cleanup()
        context.add_cleanup(isolated.run_cleanup)
        product = aio.AioProduct(
            podman, distribution, install_case_id=AIO_CASE_ID,
            panel_version=panel_version, protocol_pack=protocol_pack,
        )
        evidence = _install_aio(product)
        require(AIO_CASE_ID, not isolated.run_cleanup(), f'could not clean up {mode} target')
        return mode, evidence

    with ThreadPoolExecutor(max_workers=2) as pool:
        return dict(pool.map(install_pack, matrix.PROTOCOL_PACKS))


def _install_aio(product: aio.AioProduct) -> dict:
    case_id = product.install_case_id
    host = topology.AioTopology(
        product.podman, distribution=product.distribution,
        vision_domain=topology.VISION_DOMAIN if product.vision else None,
        panel_version=product.panel_version,
        protocol_pack=product.protocol_pack,
    ).create()
    product.host = host
    delivery = distribution_cases.deliver_candidate(host)
    return wizard_aio(product, host, delivery)


def wizard_aio(product, host, delivery, fetch=None):
    case_id = product.install_case_id
    prompt = terminal_driver.Prompt
    prompts = [
        prompt('language', r'Select language / Выберите язык \[en/ru\]: ', 'en'),
        prompt('deployment', r'Select deployment scheme[^\n]*\n(?:[^\n]*\n)+?> ', '1'),
        prompt('panel', r'Panel domain \([^\n]*\): ', host.panel_domain),
        prompt('reality', r'REALITY domain \(SNI;[^\n]*\): ', host.reality_domain),
        prompt('protocol-pack', PACK_PROMPT, str(product.protocol_pack)),
    ]
    if host.vision_domain:
        prompts.append(prompt('vision-domain', r'Vision domain \(empty — skip\): ', host.vision_domain))
    prompts.extend([
        prompt('duplicate-cover', r'Cover domain (?:\[[^\n]*\]|\([^\n]*\)): ', host.panel_domain),
        prompt('correct-cover',
               rf'{re.escape(host.panel_domain)} is already used by [^\n]+ in this plan\.\s*'
               r'Cover domain (?:\[[^\n]*\]|\([^\n]*\)): ', topology.COVER_DOMAIN),
        prompt('email', r"Email for Let's Encrypt notices \(not the Panel login\): ", host.admin_email),
        prompt('server-routing', r'Choose 1-4 or preset \[current: off\]: ', 'off'),
        prompt('shared-domain', r'Do all servers share one registered domain\? \[y/N\]: ', 'n'),
        prompt('client-routing', r'Choose 1-3 \[1\]: ', '1'),
        prompt('review-edit', r'Choose an action: ', '2'),
        prompt('review-back', r'Choose a field \(0 to go back\): ', '0'),
        prompt('apply', r'Choose an action: ', '1'),
        prompt('country', r'(?:Enter the two-letter code of its exit country|Press Enter to confirm, or type a two-letter country code): ',
               'NL', timeout_seconds=600),
        prompt('name', r'Node name in the Panel and subscriptions \([^\n]*\): ', 'Local Entry'),
    ])
    product.outcome, steps = _run_wizard(host, delivery['entrypoint'], prompts, case_id)
    require(case_id, product.outcome.stdout.count('Select deployment scheme') == 1,
            'correcting the duplicate Cover domain repeated the deployment question')
    for question, pattern in (
        ('Panel domain', r'Panel domain \([^\n]*\): '),
        ('REALITY domain', r'REALITY domain \(SNI;[^\n]*\): '),
    ):
        require(case_id, len(re.findall(pattern, product.outcome.stdout)) == 1,
                f'correcting the duplicate Cover domain repeated the question for {question}')
    state = _state_document(product.podman, host, case_id)
    state_nodes = [entry for entry in (state.get('nodes') or []) if isinstance(entry, dict)]
    require(case_id, len(state_nodes) == 1,
            f'the wizard state holds {len(state_nodes)} local nodes instead of one')
    local_entry = state_nodes[0]
    require(case_id, local_entry.get('protocolPack') == product.protocol_pack,
            f"state.json records protocolPack {local_entry.get('protocolPack')!r}, "
            f"not the selected {product.protocol_pack}")
    require(case_id, local_entry.get('visionDomain') == (host.vision_domain or None),
            f"state.json records Vision domain {local_entry.get('visionDomain')!r}, "
            f"not the selected {host.vision_domain!r}")
    require(case_id, (local_entry.get('hysteria2') or {}).get('enabled') is True,
            'the fresh node does not carry its required Hysteria2 record in state.json')
    versions = product.require_configured_versions()
    login = aio.case_panel_auth(product)
    if fetch:
        fetch(host, product)
    aio.case_subscriptions(product)
    product.wait_tunnel_ready(case_id)
    transfers = []
    for inbound, client in matrix.tuples(product.matrix, product.protocol_pack):
        facts = _matrix_transfer(product, inbound, client)
        transfers.append({key: facts[key] for key in ('client', 'inbound', 'status', 'source_ip')})
    return {'delivery': delivery, 'prompts': steps, 'vision': product.vision,
            'versions': versions, 'login_status': login['login_status'], 'transfers': transfers}


def _run_wizard(host, entrypoint, prompts, case_id, *, after_answer=None,
                before_send=None, expected_code=0, arguments=('install',),
                driver_timeout=1200.0):
    argv = [host.podman.binary, 'exec', '-it', '--env', 'PAGER=cat',
            '--env', 'PYTHONDONTWRITEBYTECODE=1', '--env', 'GOWAVE_REACHABILITY=never',
            '--env', f'GOWAVE_COUNTRY_LOOKUP_URL=http://{host.plan.echo_ip}:1/country',
            host.target_name, 'bash', entrypoint, *arguments]
    steps = []
    if hasattr(host, 'operator'):
        import shlex
        command = shlex.join(['env', *(f'{k}={v}' for k, v in host.install_environment().items()), 'PAGER=cat',
                              'PYTHONDONTWRITEBYTECODE=1', 'GOWAVE_REACHABILITY=never', f'GOWAVE_COUNTRY_LOOKUP_URL=http://{host.plan.echo_ip}:1/country',
                              'bash', entrypoint, *arguments])
        argv = [*host.operator.command(terminal=True), command]
        host.wizard_steps = steps
    started = time.monotonic()
    with terminal_driver.TerminalDriver(argv, timeout=driver_timeout) as terminal:
        for prompt in prompts:
            try:
                terminal.expect(prompt.pattern, timeout_seconds=prompt.timeout_seconds, name=prompt.name)
                if before_send is not None:
                    before_send(prompt, terminal)
                if hasattr(host, 'wizard_access'):
                    host.wizard_access(prompt.name)
                terminal.send(prompt.answer, secret=prompt.secret)
            except terminal_driver.TerminalDriverError as error:
                host.context.evidence_text(
                    f'{case_id.lower()}-wizard-failure.txt', f'completed={steps!r}; expected={prompt.name}',
                )
                raise AssertionError(
                    f'{case_id}: wizard did not complete prompt {prompt.name}: {error}'
                ) from None
            steps.append(prompt.name)
            if after_answer is not None:
                after_answer(prompt.name)
        try:
            code = terminal.finish(timeout_seconds=600)
        except terminal_driver.TerminalDriverError:
            transcript = terminal.transcript()
            stages = (
                ('register', 'Registering and provisioning '),
                ('deploy', '(SSH deployment budget:'),
                ('hardening', 'Installing prerequisites and configuring security '),
                ('certificates', 'Obtaining certificates and configuring NGINX '),
                ('verify', 'Checking services and effective security '),
                ('revoke', 'Revoking the temporary access '),
                ('summary', '=== Node Onboarding Summary ==='),
                ('retry', 'Some nodes failed. Select a node to retry, or skip:'),
            )
            seen = [stage for stage, message in stages if message in transcript]
            raise AssertionError(
                f'{case_id}: wizard did not exit after prompt {steps[-1]}; '
                f'observed phases: {", ".join(seen) or "none"}'
            ) from None
        transcript = terminal.transcript()
    require(case_id, code == expected_code, f'installer exited {code}, expected {expected_code}')
    require(case_id, ('GoWave Auto NGINX Installation Complete' in transcript) == (expected_code == 0),
            'installer completion screen disagrees with the expected outcome')
    return topology.InstallOutcome(code, transcript, '', time.monotonic() - started,
                                   'verified runtime: install (PTY)'), steps


def _panel_only_stand(context: RunContext, distribution: str, panel_version: str | None,
                      mode: str):
    if context.environment.get('product') is None:
        raise CaseNotApplicable('source-tree run has no verified runtime archive to deliver')
    isolated = RunContext('panel-only', context.artifact_dir / mode, int(context.remaining()),
                          distribution=distribution, campaign_id=context.campaign_id)
    isolated.product_root = context.product_root
    isolated.harness_root = context.harness_root
    isolated.client_build_context = context.client_build_context
    isolated.environment['product'] = context.environment['product']
    podman = Podman(isolated)
    podman.register_cleanup()
    context.add_cleanup(isolated.run_cleanup)
    host = topology.PanelOnlyTopology(podman, distribution=distribution, panel_version=panel_version).create()
    product = panel_only.PanelOnlyProduct(podman, distribution, panel_version=panel_version)
    product.host = host
    delivery = distribution_cases.deliver_candidate(host)
    return isolated, podman, host, product, delivery


def install_panel_only(context: RunContext, distribution: str, panel_version: str | None) -> dict:
    isolated, podman, host, product, delivery = _panel_only_stand(
        context, distribution, panel_version, 'panel-only-wizard',
    )
    evidence = wizard_panel(podman, host, product, delivery)
    require(PANEL_ONLY_CASE_ID, not isolated.run_cleanup(), 'could not clean up Panel-only target')
    return evidence


def partial_onboarding(context: RunContext, distribution: str, panel_version: str | None) -> dict:
    case_id = PARTIAL_SUCCESS_CASE_ID
    isolated, podman, host, product, delivery = _panel_only_stand(
        context, distribution, panel_version, 'partial-onboarding',
    )
    evidence = wizard_partial(isolated, podman, host, product, delivery, distribution, panel_version)
    require(case_id, not isolated.run_cleanup(), 'could not clean up partial installation stand')
    return evidence


def composed_wizard(context: RunContext, distribution: str, panel_version: str | None) -> dict:
    """MN-WIZARD-FLOW: a real Panel adds two nodes, fails one and retries only it."""
    if context.environment.get('product') is None:
        raise CaseNotApplicable('source-tree run has no verified runtime archive to deliver')
    case_id = WIZARD_FLOW_CASE_ID
    isolated = RunContext(
        'multi-node', context.artifact_dir / 'composed-wizard', int(context.remaining()),
        distribution=distribution, campaign_id=context.campaign_id,
    )
    isolated.product_root = context.product_root
    isolated.harness_root = context.harness_root
    isolated.client_build_context = context.client_build_context
    isolated.environment['product'] = context.environment['product']
    podman = Podman(isolated)
    podman.register_cleanup()
    context.add_cleanup(isolated.run_cleanup)

    host = ComposedWizardTopology(
        podman, distribution=distribution, panel_version=panel_version,
    ).create()
    host.start_second_node()
    delivery = distribution_cases.deliver_candidate(host)
    evidence = wizard_flow(podman, host, delivery, distribution, panel_version)
    require(case_id, not isolated.run_cleanup(), 'could not clean up composed wizard stand')
    return evidence


def _require_revocation(podman: Podman, container: str, case_id: str) -> None:
    revocation = podman.exec_bash(
        container,
        "set -Eeuo pipefail\n"
        "if [[ -f /root/.ssh/authorized_keys ]]; then\n"
        "    awk '$NF ~ /^gowave-wizard-/ { found = 1 } END { exit found }' /root/.ssh/authorized_keys\n"
        "fi\n"
        "shopt -s nullglob\n"
        "leftovers=(/etc/systemd/system/gowave-temp-key-* /usr/local/sbin/gowave-temp-key-revoke-*)\n"
        "(( ${#leftovers[@]} == 0 ))\n"
        "timers=$(systemctl list-timers --all --no-legend 'gowave-temp-key-*.timer')\n"
        "[[ -z \"$timers\" ]]\n",
        check=False, timeout=30,
    )
    require(case_id, revocation.returncode == 0,
            'temporary SSH access remains on the Remote node or could not be checked')
