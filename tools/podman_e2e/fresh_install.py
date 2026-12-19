"""Fresh interactive installation from the delivered runtime candidate."""
from __future__ import annotations

import re

from . import aio, distribution_cases, matrix, terminal_driver, topology
from .podman import Podman
from .runner import CaseNotApplicable, RunContext, require

AIO_CASE_ID = 'AIO-INSTALL-WIZARD'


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
        prompt('cover', r'Cover domain (?:\[[^\n]*\]|\([^\n]*\)): ', topology.COVER_DOMAIN),
        prompt('email', r"Email for Let's Encrypt notices \(not the Panel login\): ", host.admin_email),
        prompt('server-routing', r'Choose 1-4 or preset \[current: off\]: ', 'off'),
        prompt('shared-domain', r'Do all servers share one registered domain\? \[y/N\]: ', 'n'),
        prompt('client-routing', r'Choose 1-3 \[1\]: ', '1'),
        prompt('apply', r'Choose an action: ', '1'),
        prompt('country', r'(?:Enter the two-letter code of its exit country|Press Enter to confirm, or type a two-letter country code): ',
               'NL', timeout_seconds=600),
        prompt('name', r'Node name in the Panel and subscriptions \([^\n]*\): ', 'Local Entry'),
    ])
    argv = [host.podman.binary, 'exec', '-it', '--env', 'PAGER=cat',
            '--env', 'PYTHONDONTWRITEBYTECODE=1', '--env', 'GOWAVE_REACHABILITY=never',
            '--env', f'GOWAVE_COUNTRY_LOOKUP_URL=http://{host.plan.echo_ip}:1/country',
            host.target_name, 'bash', delivery['entrypoint'], 'install']
    try:
        dialog = terminal_driver.run_dialog(argv, prompts, overall_timeout_seconds=1200)
    except terminal_driver.TerminalDriverError as exc:
        raise AssertionError(f'{case_id}: {exc.__class__.__name__}') from None
    require(case_id, 'GoWave Auto NGINX Installation Complete' in dialog.transcript,
            'installer did not report completed deployment')
    product.outcome = topology.InstallOutcome(dialog.exit_code, dialog.transcript, '',
                                              dialog.duration_seconds, 'verified runtime: install (PTY)')
    versions = product.require_configured_versions()
    login = aio.case_panel_auth(product)
    aio.case_subscriptions(product)
    transfers = []
    for inbound, client in matrix.tuples(product.matrix, product.vision):
        aio.case_data_plane(product, inbound, client)
        transfers.append({'client': client, 'inbound': inbound['id']})
    return {'delivery': delivery, 'prompts': [step.name for step in dialog.steps],
            'vision': product.vision, 'versions': versions, 'login_status': login['login_status'],
            'transfers': transfers}
