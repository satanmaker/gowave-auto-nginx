"""Fresh interactive installation from the delivered runtime candidate."""
from __future__ import annotations

import re
import time

from . import aio, cascade_initial, distribution_cases, matrix, panel_only, target_image, terminal_driver, topology
from .podman import Podman
from .runner import CaseNotApplicable, RunContext, require

AIO_CASE_ID = 'AIO-INSTALL-WIZARD'
PANEL_ONLY_CASE_ID = 'PO-INSTALL-WIZARD'


def install_aio(context: RunContext, distribution: str, panel_version: str | None) -> dict:
    if context.environment.get('product') is None:
        raise CaseNotApplicable('source-tree run has no verified runtime archive to deliver')
    evidence = {}
    for vision in (False, True):
        mode = 'vision-on' if vision else 'vision-off'
        isolated = RunContext('aio', context.artifact_dir / mode, int(context.remaining()),
                              distribution=distribution, campaign_id=context.campaign_id)
        isolated.product_root = context.product_root
        isolated.harness_root = context.harness_root
        isolated.client_build_context = context.client_build_context
        isolated.environment['product'] = context.environment['product']
        podman = Podman(isolated)
        podman.register_cleanup()
        context.add_cleanup(isolated.run_cleanup)
        product = aio.AioProduct(podman, distribution, vision, AIO_CASE_ID, panel_version)
        evidence[mode] = _install_aio(product)
        require(AIO_CASE_ID, not isolated.run_cleanup(), f'could not clean up {mode} target')
    return evidence


def _install_aio(product: aio.AioProduct) -> dict:
    case_id = product.install_case_id
    host = topology.AioTopology(
        product.podman, distribution=product.distribution,
        vision_domain=topology.VISION_DOMAIN if product.vision else None,
        panel_version=product.panel_version,
    ).create()
    product.host = host
    delivery = distribution_cases.deliver_candidate(host)
    prompt = terminal_driver.Prompt
    prompts = [
        prompt('language', r'Select language / Выберите язык \[en/ru\]: ', 'en'),
        prompt('deployment', r'Select deployment scheme[^\n]*\n(?:[^\n]*\n)+?> ', '1'),
        prompt('panel', r'Panel domain \([^\n]*\): ', host.panel_domain),
        prompt('reality', r'REALITY domain \(SNI;[^\n]*\): ', host.reality_domain),
        prompt('vision', rf'Enable VLESS TLS Vision for {re.escape(host.panel_domain)}\? \[y/N\]: ',
               'y' if host.vision_domain else 'n'),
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
        prompt('apply', r'Choose an action: ', '1'),
        prompt('country', r'(?:Enter the two-letter code of its exit country|Press Enter to confirm, or type a two-letter country code): ',
               'NL', timeout_seconds=600),
        prompt('name', r'Node name in the Panel and subscriptions \([^\n]*\): ', 'Local Entry'),
    ])
    product.outcome, steps = _run_wizard(host, delivery['entrypoint'], prompts, case_id)
    for question in ('Select deployment scheme', 'Panel domain (', 'REALITY domain (SNI;'):
        require(case_id, product.outcome.stdout.count(question) == 1,
                f'correcting the duplicate Cover domain repeated the question for {question}')
    versions = product.require_configured_versions()
    login = aio.case_panel_auth(product)
    aio.case_subscriptions(product)
    transfers = []
    for inbound, client in matrix.tuples(product.matrix, product.vision):
        facts = aio.case_data_plane(product, inbound, client)
        transfers.append({key: facts[key] for key in ('client', 'inbound', 'status', 'source_ip')})
    return {'delivery': delivery, 'prompts': steps, 'vision': product.vision,
            'versions': versions, 'login_status': login['login_status'], 'transfers': transfers}


def _run_wizard(host, entrypoint, prompts, case_id, *, after_answer=None, expected_code=0):
    argv = [host.podman.binary, 'exec', '-it', '--env', 'PAGER=cat',
            '--env', 'PYTHONDONTWRITEBYTECODE=1', '--env', 'GOWAVE_REACHABILITY=never',
            '--env', f'GOWAVE_COUNTRY_LOOKUP_URL=http://{host.plan.echo_ip}:1/country',
            host.target_name, 'bash', entrypoint, 'install']
    steps = []
    started = time.monotonic()
    with terminal_driver.TerminalDriver(argv) as terminal:
        for prompt in prompts:
            try:
                terminal.expect(prompt.pattern, timeout_seconds=prompt.timeout_seconds, name=prompt.name)
                terminal.send(prompt.answer, secret=prompt.secret)
            except terminal_driver.TerminalDriverError:
                raise AssertionError(f'{case_id}: wizard did not complete prompt {prompt.name}') from None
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


def install_panel_only(context: RunContext, distribution: str, panel_version: str | None,
                       *, partial: bool = False) -> dict:
    if context.environment.get('product') is None:
        raise CaseNotApplicable('source-tree run has no verified runtime archive to deliver')
    mode = 'partial-onboarding' if partial else 'panel-only-wizard'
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
    fingerprint, password = cascade_initial.prepare_ssh(host)
    if partial:
        failed_container = isolated.resource_name('node-refused')
        failed_domains = (topology.NODE2_DOMAIN, topology.NODE2_REALITY_DOMAIN)
        failed_address = host.plan.second_node_ip
        host.start_secondary_node(failed_container, failed_address, failed_domains)
        target_image.assert_clean(podman, failed_container)
        host.add_dns_records({domain: {'A': [failed_address]} for domain in failed_domains})
        wrong_fingerprint, _ = cascade_initial.prepare_ssh(host, container=failed_container)
        require(PANEL_ONLY_CASE_ID, wrong_fingerprint != fingerprint,
                'duplicate host keys would not exercise the refusal')
    prompt = terminal_driver.Prompt
    prompts = [
        prompt('language', r'Select language / Выберите язык \[en/ru\]: ', 'en'),
        prompt('deployment', r'Select deployment scheme[^\n]*\n(?:[^\n]*\n)+?> ', '2'),
        prompt('panel', r'Panel domain \([^\n]*\): ', host.panel_domain),
        prompt('cover-sni', r'REALITY domain \(SNI;[^\n]*\): ', host.reality_domain),
        prompt('email', r"Email for Let's Encrypt notices \(not the Panel login\): ", host.admin_email),
        prompt('remote-count', r'How many remote nodes should be onboarded\? ', '2' if partial else '1'),
        prompt('remote', r'Node 1 primary domain \([^\n]*\): ', host.node_domain),
        prompt('duplicate-remote-reality', r'Node 1 REALITY domain \(the REALITY SNI\): ', host.reality_domain),
        prompt('correct-remote-reality',
               rf'{re.escape(host.reality_domain)} is already used by [^\n]+ in this plan\.\s*'
               r'Node 1 REALITY domain \(the REALITY SNI\): ', host.node_reality_domain),
        prompt('remote-vision', rf'Enable VLESS TLS Vision for {re.escape(host.node_domain)}\? \[y/N\]: ', 'n'),
        prompt('remote-routing', r'Choose 1-4 or preset \[current: off\]: ', 'off'),
    ]
    if partial:
        prompts.extend([
            prompt('second-domain', r'Node 2 primary domain \([^\n]*\): ', failed_domains[0]),
            prompt('second-reality', r'Node 2 REALITY domain \(the REALITY SNI\): ', failed_domains[1]),
            prompt('second-vision', rf'Enable VLESS TLS Vision for {re.escape(failed_domains[0])}\? \[y/N\]: ', 'n'),
            prompt('second-routing', r'Choose 1-4 or preset \[current: off\]: ', 'off'),
        ])
    prompts.extend([
        prompt('shared-domain', r'Do all servers share one registered domain\? \[y/N\]: ', 'n'),
        prompt('client-routing', r'Choose 1-3 \[1\]: ', '1'),
    ])
    if partial:
        prompts.append(prompt('cascade', r'Configure Cascade routing between nodes now\? \[y/N\]: ', 'n'))
    prompts.extend([
        prompt('apply', r'Choose an action: ', '1'),
        prompt('ssh-fingerprint', r'Type the confirmed fingerprint in full \(Ctrl\+C to cancel\): ',
               fingerprint, timeout_seconds=600),
        prompt('ssh-password', r'SSH password for [^\n]*: ', password, secret=True),
        prompt('remote-country', r'(?:Enter the two-letter code of its exit country|Press Enter to confirm, or type a two-letter country code): ',
               'DE', timeout_seconds=180),
        prompt('remote-name', r'Node name in the Panel and subscriptions \([^\n]*\): ', 'Remote Exit'),
    ])
    case_id = PANEL_ONLY_CASE_ID
    if partial:
        case_id = 'MN-PARTIAL-SUCCESS'
        prompts.extend([
            prompt('refused-fingerprint', r'Type the confirmed fingerprint in full \(Ctrl\+C to cancel\): ',
                   fingerprint, timeout_seconds=600),
            prompt('skip-retry', r'Some nodes failed\. Select a node to retry, or skip:\s*'
                   rf'1\) {re.escape(failed_domains[0])}\s*2\) Skip retry for all failed nodes\s*Choice: ', '2'),
        ])
    product.outcome, steps = _run_wizard(host, delivery['entrypoint'], prompts, case_id,
                                         expected_code=2 if partial else 0)
    if partial:
        output = product.outcome.stdout
        require(case_id, f'The fingerprint does not match; refusing to authorise a key on {failed_address}.' in output,
                'the declined fingerprint did not stop authorization on the second host')
        require(case_id, 'Registered and verified in the Panel: 1 of 2.' in output,
                'the batch did not disclose exactly one successful registration')
        require(case_id, output.count('SSH password for ') == 1,
                'password was requested for a host whose fingerprint was declined')
        require(case_id, password not in output, 'password leaked to the terminal transcript')
        _require_revocation(podman, failed_container, case_id)
        status = product.outcome.returncode
        product.outcome = topology.InstallOutcome(0, '', '', 0, 'verified Panel after partial install')
        versions = product.require_panel_version()
        surface = aio.panel_probe(product, case_id, 'surface')
        nodes = surface['surface']['nodes']
        require(case_id, surface['login']['status'] == 200 and nodes['status'] == 200
                and nodes['count'] == 1 and nodes['names'] == ['Remote Exit'],
                'Panel did not retain exactly the successful remote registration')
        node_uuid = nodes['uuids']['Remote Exit']
        require(case_id, bool(node_uuid) and f'registered and verified in the Panel (uuid {node_uuid})' in output,
                'the successful UUID did not match the Panel')
        _require_revocation(podman, host.node_name, case_id)
        product.case_topology = matrix.MULTI_NODE
        core_result = podman.exec(host.node_name, ['/opt/gowave-node/rw-core', 'version'], timeout=30)
        core = aio.version_token(core_result.stdout)
        receipts = []
        for inbound, client in matrix.tuples(product.matrix, False):
            fact = aio.case_data_plane(product, inbound, client, node='node', deployed_core=core)
            receipts.append({key: fact[key] for key in ('client', 'inbound', 'status', 'source_ip')})
        require(case_id, not isolated.run_cleanup(), 'could not clean up partial installation stand')
        return {'delivery': delivery, 'prompts': steps, 'versions': versions, 'exit': status,
                'node_uuid': node_uuid, 'refused_node': failed_domains[0], 'transfers': receipts,
                'temporary_access_revoked': True}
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
    node_uuid = nodes['uuids'].get('Remote Exit')
    require(case_id, bool(node_uuid) and nodes['endpoints'] == [f'{host.plan.node_ip}:3002'],
            'Panel did not retain the node name with spaces and the resolved SSH address')
    require(case_id, f'registered and verified in the Panel (uuid {node_uuid})' in product.outcome.stdout,
            'the wizard did not report the same node UUID as the Panel')
    require(case_id, inventory['default_user']['status'] == 200,
            'the default-user was not returned by the real Panel')
    host_shape = panel_only.case_host_shape(product)
    _require_revocation(podman, host.node_name, case_id)
    product.case_topology = matrix.MULTI_NODE
    remote_core = host.podman.exec(host.node_name, ['/opt/gowave-node/rw-core', 'version'], timeout=30)
    core = aio.version_token(remote_core.stdout)
    transfers = []
    for inbound, client in matrix.tuples(product.matrix, False):
        facts = aio.case_data_plane(product, inbound, client, node='node', deployed_core=core)
        transfers.append({key: facts[key] for key in ('client', 'inbound', 'status', 'source_ip')})
    require(case_id, not isolated.run_cleanup(), 'could not clean up Panel-only target')
    return {'delivery': delivery, 'prompts': steps, 'versions': versions, 'login_status': login,
            'node_count': nodes['count'], 'node_uuid': node_uuid, 'resolved_ssh_endpoint': nodes['endpoints'][0],
            'traffic_listeners': host_shape['traffic_listeners'],
            'udp_443_listeners': host_shape['udp_443_listeners'], 'temporary_access_revoked': True,
            'transfers': transfers}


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
