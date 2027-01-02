"""Рабочая пара: установка и регистрация с независимого терминала оператора."""
from pathlib import Path
import shlex
import signal
from tempfile import TemporaryDirectory

from tools.podman_e2e import multi_node, preparation, topology
from tools.podman_e2e.terminal_driver import Prompt
from tools.podman_e2e.podman import Podman, require_rootful
from tools.podman_e2e.runner import RunContext
from tools.podman_e2e.runtime_distribution import prepare_product, prepare_support
from ..pilot import registration
from ..preparation import write_record
from .podman import _cleanup, operator_access


def _scan_error_codes(errors):
    codes = []
    for text in errors or []:
        text = str(text)
        if text.startswith('the trace ends inside '):
            codes.append('trace_ends_inside:' + text[len('the trace ends inside '):].split(' ', 1)[0])
        elif text.startswith('a resumed exec record names a process'):
            codes.append('resumed_without_unfinished')
        elif text.startswith('a resumed exec record holds no exec call'):
            codes.append('resumed_without_exec')
        elif text.startswith('an exec record holds no argv vector'):
            codes.append('exec_without_argv')
        elif text.startswith('no SECRET_KEY'):
            codes.append('no_secret')
        elif text.startswith('the client the deployment'):
            codes.append('no_client')
        elif text.startswith('the trace file is absent'):
            codes.append('trace_absent')
        elif text.startswith('the scanner printed no JSON'):
            codes.append('scanner_no_json')
        else:
            codes.append('other')
    return codes[:8]


class PairEngine(Podman):
    def build(self, tag, base_alias, containerfile, context_dir, build_args=None):
        owned = 'localhost/' + self.context.run_id + '-' + tag.replace(':', '-')
        if owned not in self._built_images:
            super().build(owned, base_alias, containerfile, context_dir, build_args)
        return owned

    def ensure_image(self, alias):
        owned = 'localhost/' + self.context.run_id + '-' + alias.replace(':', '-')
        return owned if owned in self._built_images else super().ensure_image(alias)


class Pair(topology.MultiNodeTopology):
    def create(self):
        super().create()
        for name in (self.target_name, self.node_name):
            self.podman.exec_bash(name, 'set -eu; rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub; '
                                  'ssh-keygen -A; systemctl restart ssh.service')
        self.operator = operator_access(self.podman, 'panel', self.target_name, self.network,
                                        self.context.secret_dir, self.client_name)
        self.remote = operator_access(self.podman, 'remote-node-1', self.node_name, self.network,
                                      self.context.secret_dir, self.client_name)
        self.access = self.logins()
        return self

    def transfer_facts(self, *args, **kwargs):
        kwargs['expect_refusal'] = True
        self.transfer_result = super().transfer_facts(*args, **kwargs)
        return self.transfer_result

    def logins(self):
        facts = {target.role: target.login() for target in (self.operator, self.remote)}
        if not all(item['authenticated'] for item in facts.values()):
            raise topology.TopologyError('Не подтверждён новый вход')
        return facts

    def dispatch(self, script, timeout, prefix, prompts=()):
        settings = ' '.join(f'{key}={shlex.quote(value)}' for key, value in self.install_environment().items())
        dialog = self.operator.dialog(f'export GOWAVE_REACHABILITY=never {settings}; {script}', prompts, timeout)
        self.context.evidence_text(prefix + '.stdout.log', dialog.transcript)
        write_record(self.context.artifact_dir / (prefix + '-dialog.json'), {
            'exit': dialog.exit_code, 'interrupted': dialog.interrupted,
            'answered': [step.name for step in dialog.steps if step.answered],
        })
        return topology.InstallOutcome(returncode=dialog.exit_code, stdout=dialog.transcript, stderr='',
                                       duration=dialog.duration_seconds, command=script)

    def install(self):
        name = Prompt('local-node-name', r'(?:Node name in the Panel and subscriptions|Имя ноды в панели и подписке) '
                      r'\([^\n]*list[^\n]*\):', 'local-node', timeout_seconds=topology.INSTALL_TIMEOUT_SECONDS)
        return self.dispatch(self.install_script(), topology.INSTALL_TIMEOUT_SECONDS, 'aio-install', [name])

    def node_add(self, name=topology.NODE_NODE_NAME, *, observe=False, evidence_prefix=None, **options):
        script = self.node_add_script(name, **options)
        prefix = evidence_prefix or 'mn-node-add'
        if not observe and not getattr(self, 'observe_registration', False):
            return self.dispatch(script, topology.NODE_ADD_TIMEOUT_SECONDS, prefix)
        from tools.podman_e2e import argv_probe
        engine, panel = self.podman, self.target_name
        observer = argv_probe.ensure_strace(engine, panel)
        if not observer['ok'] or not argv_probe.deliver(engine, panel)['delivered']:
            raise topology.TopologyError('Недоступно наблюдение аргументов на Панели')
        engine.exec_bash(panel, argv_probe.trace_reset_script())
        command = argv_probe.strace_prefix(argv_probe.TRACE_PATH, observer['limit']) + script
        try:
            from .remote_argv import observe as observe_remote
            secret, error = argv_probe.extract_secret(engine, panel)
            if error or not secret:
                raise topology.TopologyError('Не получен материал для сверки аргументов')
            remote = self.remote2 if options.get('address') == self.plan.second_node_ip else self.remote
            remote_facts = {}
            with observe_remote(remote, secret, remote_facts):
                outcome = self.dispatch('umask 077; ' + command, topology.NODE_ADD_TIMEOUT_SECONDS, prefix)
            verdict = argv_probe.scan(engine, panel, secret, observer['client'])
            self.dispatch_observation = {key: verdict[key] for key in (
                'status', 'exec_count', 'ssh_execs', 'secret_found', 'truncated', 'abbreviated', 'trace_removed')}
            self.dispatch_observation['remote'] = remote_facts
            self.dispatch_observation['trace_bytes'] = verdict['trace_bytes']
            self.dispatch_observation['scan_errors'] = len(verdict['errors'])
            self.dispatch_observation['scan_error_codes'] = _scan_error_codes(verdict['errors'])
            write_record(self.context.artifact_dir / (prefix + '-argv.json'), self.dispatch_observation)
            if verdict['secret_found']:
                raise AssertionError('Секрет в аргументах процесса Панели')
            if verdict['status'] != 'PASS' or not verdict['ssh_execs'] or not verdict['trace_removed']:
                raise topology.TopologyError('Неполное наблюдение запуска SSH')
            return outcome
        finally:
            engine.exec_bash(panel, argv_probe.trace_reset_script())


def execute(path, cell, archive):
    require_rootful()
    observed = {}
    state = {'owner': cell['run_id']}
    key = 'aio/install'
    with TemporaryDirectory(prefix='gowave-pair-') as scratch:
        root = Path(scratch)
        context = RunContext('multi-node', path / 'pair', 6300, run_id=cell['run_id'], keep=True,
                             secret_dir=root, distribution=cell['distribution'], selection_mode='selected',
                             filters=cell['only'], campaign_id=cell['campaign_id'])
        engine = PairEngine(context)
        context.install_signal_handlers()
        try:
            context.product_root = root / 'product'
            context.harness_root = root / 'harness'
            context.environment['product'] = prepare_product(archive.resolve(), context.product_root,
                                                              delivery=root / 'delivery')
            prepare_support(Path(__file__).resolve().parents[3], context.harness_root)
            preparation.prepare_cell(context, engine)
            product = multi_node.MultiNodeProduct(engine, cell['distribution'], panel_pack=1, node_pack=1)
            host = Pair(engine, distribution=cell['distribution'], vision_domain=None, node_vision_domain=None,
                        protocol_pack=1, node_protocol_pack=1)
            host.create()
            host.require_roles()
            state['initial_access'] = host.access
            write_record(path / 'pair-state.json', state)
            install = product.panel.install(host=host)
            product.topology = host
            observed[key] = {'status': 'PASS', 'facts': {'exit': install['install_returncode'],
                             'access': host.logins(), 'panel_version': install['panel_version']}}
            write_record(path / 'pair-steps.json', observed)
            key = 'pilot/register'
            product.trust = host.pin_node_trust()
            evidence = multi_node.case_node_registration(product)
            nodes = multi_node.case_cluster_nodes(product)
            hosts = multi_node.case_cluster_hosts(product)
            squad = multi_node.case_cluster_squad(product)
            facts = registration(evidence, nodes, hosts, squad, host.logins())
            observed[key] = {'status': 'PASS', 'facts': facts}
            if cell['steps'][-1]['step_id'] == 'pilot/remote-exit':
                write_record(path / 'pair-steps.json', observed)
                key = 'pilot/remote-exit'
                from .podman_traffic import remote_exit
                observed[key] = {'status': 'INCOMPLETE', 'facts': {}}
                measured = remote_exit(product, path, cell, observed[key]['facts'])
                observed[key].update(status='PASS', measurements=[measured])
        except Exception as error:
            failure = observed.setdefault(key, {'facts': {'owner': context.run_id}})
            failure.update(status='FAIL' if isinstance(error, AssertionError) else 'INCOMPLETE',
                           reason=type(error).__name__)
            if hasattr(error, 'signum'):
                failure['facts']['signal'] = error.signum
            write_record(path / 'pair-steps.json', observed)
            if isinstance(error, AssertionError):
                context.evidence_text('pair-error.log', str(error))
        finally:
            for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
                signal.signal(signum, signal.SIG_IGN)
            try:
                write_record(path / 'pair-steps.json', observed)
            finally:
                try:
                    state['cleanup'] = _cleanup(engine, state)
                    write_record(path / 'pair-state.json', state)
                finally:
                    context.restore_signal_handlers()
    return observed, state['cleanup']
