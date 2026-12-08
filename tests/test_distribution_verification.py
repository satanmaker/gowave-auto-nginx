"""Publication evidence is independently bound to actual runtime bytes."""
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
import yaml

from tools import verify_distribution as verifier
from tools.prepare_release import RUNTIME_ROOT_FILES


class TestDistributionVerification(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.results = self.root / 'results'
        self.results.mkdir()
        self.archive = self.root / ('gowave-auto-nginx-runtime-v1.2.3-' + 'a' * 12 + '.tar.gz')
        payload = {name: b'fixture\n' for name in RUNTIME_ROOT_FILES}
        manifest = {'format_version': 1, 'kind': 'runtime', 'release_id': 'v1.2.3',
                    'commit': 'a' * 40, 'tree': 'b' * 40, 'selection_sha256': 'c' * 64,
                    'files': [{'path': name, 'size': len(data), 'mode': '0644',
                               'sha256': hashlib.sha256(data).hexdigest()}
                              for name, data in sorted(payload.items())]}
        payload['distribution.json'] = (json.dumps(manifest, sort_keys=True, indent=2) + '\n').encode()
        with tarfile.open(self.archive, 'w:gz') as archive:
            for name, data in payload.items():
                info = tarfile.TarInfo(name)
                info.mode, info.size = 0o644, len(data)
                archive.addfile(info, io.BytesIO(data))
        digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.archive.with_name(self.archive.name + '.sha256').write_text(
            f'{digest}  {self.archive.name}\n# commit {"a" * 40}\n# tree {"b" * 40}\n# kind runtime\n# release v1.2.3\n')
        self.identity = verifier.archive_identity(self.archive)
        self.catalog = self.root / 'catalog.yaml'
        self.case_ids = ['FIXTURE', 'DIST-RUNTIME', 'DIST-RUNTIME-REFUSED']
        self.catalog.write_text(yaml.safe_dump({'cases': [
            {'id': name, 'topology': list(verifier.TOPOLOGIES), 'runs_in': ['podman'],
             'assertion_sha256': 'd' * 64} for name in self.case_ids]}))
        self.records = []
        for topology in verifier.TOPOLOGIES:
            for distro in verifier.DISTRIBUTIONS:
                path = self.results / (topology + '-' + distro) / 'result.json'
                path.parent.mkdir()
                cases = [{'id': name, 'status': 'PASS', 'assertion_sha256': 'd' * 64}
                         for name in self.case_ids]
                if topology == 'aio':
                    cases.append({'id': 'DIST-BOOTSTRAP', 'status': 'PASS', 'assertion_sha256': 'd' * 64})
                path.write_text(json.dumps({
                    'schema': 'gowave-podman-e2e-result/v1', 'topology': topology, 'distribution': distro,
                    'overall': 'PASS', 'reused': False, 'reused_from': None,
                    'environment': {'product': self.identity},
                    'executed': [case['id'] for case in cases], 'cases': cases}))
                self.records.append(path)

    def verify(self):
        return verifier.verify(self.archive, self.results, self.catalog)

    def test_exact_matrix_passes_and_missing_cell_is_incomplete(self):
        code, report = self.verify()
        self.assertEqual(code, 0)
        self.assertEqual(len(report['cells']), 12)
        self.records[0].unlink()
        self.assertEqual(self.verify()[0], 2)

    def test_runtime_probes_alone_cannot_replace_the_complete_suite(self):
        path = self.records[0]
        record = json.loads(path.read_text())
        record['cases'] = [case for case in record['cases'] if case['id'] != 'FIXTURE']
        record['executed'] = [case['id'] for case in record['cases']]
        path.write_text(json.dumps(record))
        with self.assertRaisesRegex(ValueError, 'FIXTURE'):
            self.verify()

    def test_incomplete_cell_is_not_reported_as_corruption(self):
        path = self.records[0]
        record = json.loads(path.read_text())
        record['overall'] = 'INCOMPLETE'
        path.write_text(json.dumps(record))
        code, report = self.verify()
        self.assertEqual(code, 2)
        self.assertEqual(report['verdict'], 'INCOMPLETE')

    def test_all_reports_agreeing_on_wrong_manifest_are_refused(self):
        for path in self.records:
            record = json.loads(path.read_text())
            record['environment']['product']['runtime_manifest_sha256'] = 'f' * 64
            path.write_text(json.dumps(record))
        with self.assertRaisesRegex(ValueError, 'identity mismatch'):
            self.verify()

    def test_reused_failed_partial_duplicate_and_assertion_changes_are_refused(self):
        path = self.records[0]
        original = path.read_text()
        for change in ('reused', 'overall', 'executed', 'cases', 'assertion'):
            with self.subTest(change=change):
                record = json.loads(original)
                if change == 'reused':
                    record['reused'] = True
                elif change == 'overall':
                    record['overall'] = 'FAIL'
                elif change == 'executed':
                    record['executed'] = []
                elif change == 'cases':
                    record['cases'] = []
                else:
                    record['cases'][0]['assertion_sha256'] = 'f' * 64
                path.write_text(json.dumps(record))
                with self.assertRaises(ValueError):
                    self.verify()
        path.write_text(original)
        duplicate = self.results / 'duplicate'
        duplicate.mkdir()
        (duplicate / 'result.json').write_text(original)
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            self.verify()

    def test_harness_support_does_not_copy_product_or_entire_source(self):
        from tools.podman_e2e.runtime_distribution import prepare_support, SUPPORT_FILES
        from tools.verify_distribution import ROOT
        destination = self.root / 'support'
        prepare_support(ROOT, destination)
        self.assertEqual({str(path.relative_to(destination)) for path in destination.rglob('*') if path.is_file()},
                         set(SUPPORT_FILES))
        self.assertFalse((destination / 'modules').exists())
        self.assertFalse((destination / 'assets').exists())
        self.assertFalse((destination / 'gowave-auto.sh').exists())

    def test_product_is_prepared_without_source_tree_files(self):
        from tools.podman_e2e.runtime_distribution import prepare_product
        destination = self.root / 'product'
        self.assertEqual(prepare_product(self.archive, destination), self.identity)
        self.assertEqual({path.name for path in destination.iterdir()},
                         set(RUNTIME_ROOT_FILES) | {'distribution.json'})
        self.assertFalse((destination / 'tools').exists())
        self.assertFalse((destination / 'tests').exists())

    def test_draft_revision_matches_source_and_changes_only_with_working_bytes(self):
        import os
        import shutil
        import subprocess
        from tools.verify_distribution import ROOT
        source, runtime = self.root / 'source-tree', self.root / 'runtime-tree'
        for tree in (source, runtime):
            tree.mkdir()
            shutil.copyfile(ROOT / 'gowave-auto.sh', tree / 'gowave-auto.sh')
            shutil.copytree(ROOT / 'modules', tree / 'modules', ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        (source / '.git').mkdir()
        (source / 'tests').mkdir()
        (source / 'tests/irrelevant.py').write_text('development only')
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
        env.pop('GOWAVE_INSTALLER_REVISION', None)

        def revision(tree):
            command = 'source "$1/modules/draft.sh"; draft_installer_revision "$1"'
            return subprocess.check_output(['bash', '-c', command, 'revision', str(tree)], env=env, text=True)

        self.assertEqual(revision(source), revision(runtime))
        before = revision(runtime)
        subprocess.run(['python3', '-c', 'import api_client'], cwd=runtime / 'modules', env=env, check=True)
        self.assertFalse(list(runtime.rglob('__pycache__')))
        self.assertEqual(revision(runtime), before)
        with (runtime / 'modules/draft.sh').open('a') as stream:
            stream.write('\n')
        self.assertNotEqual(revision(runtime), before)

    def test_failed_verification_cannot_leave_a_stale_pass_sidecar(self):
        destination = self.archive.with_name(self.archive.name + '.acceptance.json')
        destination.write_text('{"verdict": "PASS"}\n')
        self.archive.write_bytes(self.archive.read_bytes() + b'changed')
        self.assertEqual(verifier.main(['--archive', str(self.archive), '--results', str(self.results)]), 1)
        self.assertFalse(destination.exists())

    def test_archive_byte_change_is_refused(self):
        self.archive.write_bytes(self.archive.read_bytes() + b'changed')
        with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
            self.verify()
