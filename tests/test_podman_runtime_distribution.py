"""The container's /repo is product bytes, and test-only probes move to /harness."""
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest import mock

from tools.podman_e2e import podman as podman_module


class TestRuntimeMount(unittest.TestCase):
    def make(self, product=None, harness=None):
        context = SimpleNamespace(run_id='run', topology='aio', product_root=product, harness_root=harness)
        instance = podman_module.Podman(context)
        instance.ensure_image = lambda alias: 'image@sha256:' + 'a' * 64
        captured = {}
        instance._run = lambda args, **kwargs: captured.setdefault('args', list(args))
        return instance, captured

    def test_runtime_mounts_product_instead_of_the_checkout(self):
        product, harness = Path('/tmp/product'), Path('/tmp/harness')
        instance, captured = self.make(product, harness)
        instance.run('host', 'base', 'net')
        args = captured['args']
        self.assertIn(f'{product}:/repo:ro', args)
        self.assertIn(f'{harness}:/harness:ro', args)
        self.assertFalse(any(str(Path(__file__).resolve().parents[1]) + ':/repo:ro' == value for value in args))

    def test_source_mode_keeps_the_checkout_mount_only(self):
        instance, captured = self.make()
        instance.run('host', 'base', 'net')
        args = captured['args']
        self.assertEqual(len([value for value in args if value.endswith(':/repo:ro')]), 1)
        self.assertFalse(any('/harness:ro' in value for value in args))

    def test_probe_paths_are_rewritten_only_in_runtime_mode(self):
        instance, _ = self.make(Path('/tmp/product'), Path('/tmp/harness'))
        self.assertEqual(
            instance._runtime_paths(['python3', '/repo/tools/podman_e2e/dns_probe.py',
                                     '/repo/tests/fixtures/dns_server.py',
                                     '/repo/gowave-auto.sh']),
            ['python3', '/harness/tools/podman_e2e/dns_probe.py',
             '/harness/tests/fixtures/dns_server.py', '/repo/gowave-auto.sh'])
        source, _ = self.make()
        argv = ['python3', '/repo/tools/podman_e2e/dns_probe.py']
        self.assertEqual(source._runtime_paths(argv), argv)

    def test_probe_spawn_uses_the_same_rewrite(self):
        from tools.podman_e2e import ingress
        instance, _ = self.make(Path('/tmp/product'), Path('/tmp/harness'))
        instance.binary = 'podman'
        backend = ingress.PodmanBackend(instance)
        with mock.patch.object(ingress.subprocess, 'Popen') as started:
            backend.spawn_probe('engine', ['python3', '-u', '/repo/tools/podman_e2e/ingress_probe.py'])
        argv = started.call_args.args[0]
        self.assertEqual(argv[-1], '/harness/tools/podman_e2e/ingress_probe.py')
        self.assertIn('exec', argv)

    def test_missing_product_module_cannot_fall_back_to_harness(self):
        import tempfile
        from tools.podman_e2e.panel_surface import _client_source
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            harness, product = root / 'harness', root / 'product'
            (harness / 'modules').mkdir(parents=True)
            product.mkdir()
            (harness / 'modules/api_client.py').write_text('unexpected fallback')
            with self.assertRaises(FileNotFoundError):
                _client_source('modules/api_client.py', harness, product)
            (product / 'modules').mkdir()
            (product / 'modules/api_client.py').write_text('actual product')
            self.assertEqual(_client_source('modules/api_client.py', harness, product), 'actual product')

    def test_runtime_cases_are_declared_in_all_three_topologies(self):
        import tempfile
        from tools.podman_e2e import aio, multi_node, panel_only, distribution_cases
        from tools.podman_e2e.runner import RunContext
        with tempfile.TemporaryDirectory() as temporary:
            for name, module in (('aio', aio), ('multi-node', multi_node), ('panel-only', panel_only)):
                with self.subTest(topology=name):
                    context = RunContext(name, Path(temporary), budget_seconds=60)
                    self.addCleanup(context.run_cleanup)
                    cases = module.cases(SimpleNamespace(context=context))
                    ids = [case.id for case in cases]
                    self.assertIn(distribution_cases.CASE_ID, ids)
                    self.assertIn(distribution_cases.REFUSED_CASE_ID, ids)

    def test_runtime_case_rejects_foreign_manifest(self):
        import json
        from tools.podman_e2e.distribution_cases import case_runtime
        identity = {'product_commit': 'a' * 40, 'runtime_manifest_sha256': 'b' * 64}
        facts = {'commit': 'f' * 40, 'manifest_sha256': 'b' * 64, 'errors': [], 'file_count': 65}
        product = SimpleNamespace(
            context=SimpleNamespace(environment={'product': identity}),
            require_installed=lambda: SimpleNamespace(target_name='target'),
            podman=SimpleNamespace(exec=lambda *args, **kwargs:
                                   SimpleNamespace(returncode=0, stdout=json.dumps(facts), stderr='')))
        with self.assertRaisesRegex(AssertionError, 'commit differs'):
            case_runtime(product)

    def test_exec_passes_rewritten_arguments(self):
        instance, captured = self.make(Path('/tmp/product'), Path('/tmp/harness'))
        instance._run = lambda args, **kwargs: captured.setdefault('args', list(args))
        instance.exec('host', ['python3', '/repo/tools/podman_e2e/http_probe.py'])
        self.assertEqual(captured['args'][-1], '/harness/tools/podman_e2e/http_probe.py')

    def test_archive_layout_resolves_rendered_probes_without_checkout(self):
        import ast
        import os
        import re
        import shutil
        import subprocess
        import tempfile
        from tools.podman_e2e import cascade_e2e, runtime_distribution, server_routing

        checkout = Path(__file__).resolve().parents[1]
        product_paths = (checkout / 'packaging/runtime-files.txt').read_text().splitlines()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            product, harness = root / 'repo', root / 'harness'
            for name in product_paths:
                if name.startswith('modules/') and name.endswith('.py'):
                    target = product / name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(checkout / name, target)
            runtime_distribution.prepare_support(checkout, harness)
            instance, _ = self.make(product, harness)
            host = SimpleNamespace(
                podman=instance, target_name='target', engine_client=lambda: 'engines',
                plan=SimpleNamespace(data_echo_ip='203.0.114.10'),
            )
            deployment = SimpleNamespace(host=host)
            with mock.patch.object(instance, '_run', return_value=SimpleNamespace(
                    returncode=0, stdout='{"status": 200, "body": {}}', stderr='')) as captured:
                cascade_e2e._probe_engine(deployment, engine='xray', sub_url='https://panel.example/sub', target_substr='test')
                command = captured.call_args.args[0]
                probe_path = next(arg for arg in command if arg.endswith('/cascade_probe.py'))
                cascade_e2e._panel_api(deployment, 'GET', '/api/nodes')
                command = captured.call_args.args[0]
                cascade_script = next(arg for arg in command if 'from panel_surface import' in arg)

            self.assertEqual(probe_path, '/harness/tools/podman_e2e/cascade_probe.py')
            self.assertNotIn('tools/podman_e2e/cascade_probe.py', product_paths)
            self.assertNotIn('tools/podman_e2e/server_routing.py', product_paths)
            self.assertFalse((harness / 'tools/podman_e2e/absent_ingress_probe.py').exists())
            routing_script, = instance._runtime_paths([
                server_routing._dual_outbound_host_probe_script('203.0.114.10', '203.0.114.0/24', '203.0.114.11')
            ])
            self.assertIn('/harness/tools/podman_e2e', cascade_script)
            self.assertIn('/harness', routing_script)
            env = {**os.environ, 'PYTHONPATH': '', 'PYTHONNOUSERSITE': '1'}

            def run_imports(script):
                # Keep the actual shell invocation and Python import preamble, not the live probe body.
                start = re.search(r"<<'([^']+)'\n", script)
                end = '\n' + start[1]
                code = script[start.end():script.index(end, start.end())]
                source = ''.join(
                    ast.get_source_segment(code, node) + '\n'
                    for node in ast.parse(code).body
                    if isinstance(node, (ast.Import, ast.ImportFrom))
                    or (isinstance(node, ast.Expr) and ast.unparse(node).startswith('sys.path.insert('))
                )
                command = (script[:start.end()] + source + start[1] + '\n')
                command = command.replace('/harness', str(harness)).replace('/repo', str(product))
                return subprocess.run(['bash', '-c', command], cwd=root, env=env, capture_output=True, text=True, timeout=10)

            probe = harness / probe_path.removeprefix('/harness/')

            def run_probe():
                return subprocess.run(['python3', '-I', str(probe), '--help'], cwd=root, env=env,
                                      capture_output=True, text=True, timeout=10)

            for result in (run_probe(), run_imports(cascade_script), run_imports(routing_script)):
                self.assertEqual(result.returncode, 0, result.stderr)
            for missing in (probe, probe.with_name('traffic_probe.py')):
                with self.subTest(missing=missing.name):
                    saved = missing.with_suffix('.saved')
                    missing.rename(saved)
                    try:
                        result = run_probe()
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn(missing.stem, result.stderr)
                    finally:
                        saved.rename(missing)
            (probe.parent / 'server_routing.py').unlink()
            result = run_imports(routing_script)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('tools.podman_e2e.server_routing', result.stderr)
