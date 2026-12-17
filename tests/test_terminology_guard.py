#!/usr/bin/env python3
"""Canonical vocabulary in active repository files, with local explicit exemptions."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parent.parent
PATTERNS = (
    re.compile(r'master|worker|decoy|camouflage', re.IGNORECASE),  # terminology-guard: allow
    re.compile(r'cover[ _-]*apex|static[ _-]+cover|XTLS[ _-]+domain|домен\s+XTLS|VLESS-XTLS', re.IGNORECASE),  # terminology-guard: allow
    re.compile(r'\b(?:воркер\w*|узел\w*|узл\w*|камуфляж\w*|заглуш(?:к\w*|ек)|маскировочн\w*|апекс\w*|мастер\w*)', re.IGNORECASE),  # terminology-guard: allow
    re.compile(r'\b(?:bridge\w*|мост\w*)\b', re.IGNORECASE),  # terminology-guard: allow
)
WIZARD = re.compile(r'\bмастер(?:а|у|ом|е)? настройки\b', re.IGNORECASE)  # terminology-guard: allow
START = '<!-- terminology-guard: allow-legacy-list-start -->'
END = '<!-- terminology-guard: allow-legacy-list-end -->'
INLINE = '<!-- terminology-guard: allow -->'
PYTHON_INLINE = '# terminology-guard: allow'
FROZEN = {'docs/DECOY_ROTATION_EVALUATION.md', 'docs/BRIDGE_NODE_STUDY.md', 'TECHNICAL_AUDIT.md', 'XRAY_CORE_PIN_SWAP_STUDY.md'}  # terminology-guard: allow
TECHNICAL = (
    'master process', 'to the master:', 'worker_processes', 'worker_connections',  # terminology-guard: allow
    'worker generation', 'worker process', 'max_workers', '--workers',  # terminology-guard: allow
    'xtls-rprx-vision', 'XTLS/Xray-core', 'github.com/XTLS/',
    'after_workers', 'before_workers', 'worker_pids', 'wait_for_new_workers',
    'NGINX master', 'read no worker', 'master_pid', 'Master running', 'master running', 'sqlite_master', 'ControlMaster',
    'Podman bridge', 'bridge network', 'network bridge', 'internal bridge',  # terminology-guard: allow
)
POOL_PATHS = {'tests/run_ci.py', 'tests/test_run_ci_parallel.py'}
POOL_TOKENS = (
    '--worker-class', '--worker-suite', '--worker-result', '--worker-dir',  # terminology-guard: allow
    'WORKER_CLASS_TIMEOUT_SECONDS', '_run_worker_class', 'gowave-ci-workers-',  # terminology-guard: allow
    'PARALLEL WORKER FAILURES', 'Worker timed out', 'worker produced no result file',  # terminology-guard: allow
)


def active_path(path):
    name = path.as_posix()
    if name in FROZEN or name.startswith(('openspec/changes/', 'docs/research/')):
        return False
    if name.startswith(('docs/TRIAGE-', 'docs/NETBIRD_')):
        return False
    if path.suffix in {'.sh', '.py'} or name.endswith('.env.example'):
        return True
    if name.startswith('README') or name == 'AGENTS.md':
        return True
    if name.startswith('docs/') and path.suffix == '.md':
        return True
    if name.startswith('openspec/specs/') and path.suffix == '.md':
        return True
    if name.startswith('tests/cases/') or name.startswith('packaging/'):
        return True
    if name.startswith(('.github/workflows/', '.github/actions/')) and path.suffix in {'.yml', '.yaml'}:
        return True
    return name.startswith('.agents/skills/') and path.name == 'SKILL.md'


def violations(path, text):
    """Return file, one-based line and offending token without suppressing a file."""
    name = Path(path).as_posix()
    markdown = name.endswith('.md')
    test = name.startswith(('tests/', 'tools/tests/')) and name.endswith('.py')
    result = []
    opened = None
    in_suites = False
    for number, line in enumerate(text.splitlines(), 1):
        if name == 'tests/run_ci.py':
            if line.startswith('SUITES = {'):
                in_suites = True
            elif in_suites and line == '}':
                in_suites = False
        if markdown and line.strip() == START:
            if opened is not None:
                result.append((name, number, 'nested exemption'))
            opened = number
            continue
        if markdown and line.strip() == END:
            if opened is None:
                result.append((name, number, 'unmatched exemption end'))
            opened = None
            continue
        if opened is not None:
            continue
        if markdown and INLINE in line:
            continue
        if test and line.rstrip().endswith(PYTHON_INLINE):
            continue
        clean = WIZARD.sub('', line)
        for token in TECHNICAL:
            clean = clean.replace(token, '')
        if name in POOL_PATHS:
            for token in POOL_TOKENS:
                clean = clean.replace(token, '')
            # tests/run_ci.py names its CI execution pool with the legacy role
            # words in messages and dispatch helpers; that is parallel execution,
            # not a GoWave server role. Keep SUITES itself checked so legacy
            # test class names in the registry still fail the guard.
            if not (name == 'tests/run_ci.py' and in_suites):
                for token in ('worker', 'Worker', 'WORKER', 'master', 'Master', 'MASTER'):  # terminology-guard: allow
                    clean = clean.replace(token, '')
        if name == 'tools/live_vps/config.py':
            clean = clean.replace('"master"', '').replace("'master'", '')  # terminology-guard: allow
        for pattern in PATTERNS:
            result.extend((name, number, match.group()) for match in pattern.finditer(clean))
    if opened is not None:
        result.append((name, opened, 'unclosed exemption'))
    return result


class TestTerminologyGuard(unittest.TestCase):
    def test_active_repository_vocabulary(self):
        paths = []
        for base in ('modules', 'assets', 'tests', 'tools', 'docs', 'openspec/specs', 'packaging', '.github/workflows', '.github/actions', '.agents/skills'):
            paths.extend(path for path in (ROOT / base).rglob('*') if path.is_file())
        paths.extend(path for path in ROOT.iterdir() if path.is_file())
        found = []
        for path in sorted(set(paths)):
            relative = path.relative_to(ROOT)
            if active_path(relative):
                found.extend(violations(relative, path.read_text(encoding='utf-8')))
        self.assertEqual(found, [], '\n'.join(f'{path}:{line}: {term}' for path, line, term in found))

    def test_marked_lists_do_not_exempt_surrounding_prose(self):
        for path in ('docs/GLOSSARY.md', 'openspec/specs/project-terminology/spec.md'):
            text = START + '\nworker\n' + END + '\nCanonical prose.\n'  # terminology-guard: allow
            self.assertEqual(violations(path, text), [])
            self.assertEqual(violations(path, text + 'worker\n'), [(path, 5, 'worker')])  # terminology-guard: allow

    def test_inline_exemptions_are_local(self):
        self.assertEqual(violations('docs/GLOSSARY.md', 'worker ' + INLINE), [])  # terminology-guard: allow
        text = 'worker ' + PYTHON_INLINE + '\nworker\n'  # terminology-guard: allow
        self.assertEqual(violations('tests/test_terminology_guard.py', text), [('tests/test_terminology_guard.py', 2, 'worker')])  # terminology-guard: allow
        self.assertTrue(violations('modules/example.py', text))

    def test_broken_exemptions_are_refused(self):
        for text in (START, END, START + '\n' + START + '\n' + END):
            self.assertTrue(violations('docs/GLOSSARY.md', text))

    def test_wizard_cases_and_technical_terms_are_allowed(self):
        text = 'Мастер настройки; мастера настройки; мастеру настройки; мастером настройки; мастере настройки'  # terminology-guard: allow
        self.assertEqual(violations('docs/guide.md', text), [])
        self.assertEqual(violations('modules/nginx.sh', '\n'.join(TECHNICAL)), [])
        self.assertTrue(violations('docs/guide.md', 'мастер'))  # terminology-guard: allow

    def test_frozen_paths_and_active_guard_are_distinct(self):
        for path in ('openspec/changes/example/tasks.md', 'docs/TRIAGE-example.md', 'docs/research/example.py'):
            self.assertFalse(active_path(Path(path)))
        for path in ('docs/GLOSSARY.md', 'openspec/specs/project-terminology/spec.md', 'tests/test_terminology_guard.py', 'tools/live_vps_config.env.example'):
            self.assertTrue(active_path(Path(path)))

    def test_guarded_variants_and_suites_are_caught(self):
        self.assertEqual(violations('tests/test_wizard.py', 'class TestCoverApex:\n'), [('tests/test_wizard.py', 1, 'CoverApex')])  # terminology-guard: allow
        self.assertEqual(violations('docs/guide.md', 'Без заглушек.\n'), [('docs/guide.md', 1, 'заглушек')])  # terminology-guard: allow
        self.assertEqual(violations('README.md', 'static cover site\n'), [('README.md', 1, 'static cover')])  # terminology-guard: allow
        ci_text = 'SUITES = {\n    "nonroot": [\n        "test_worker_foo.TestWorker",\n    ],\n}\n'  # terminology-guard: allow
        self.assertTrue(violations('tests/run_ci.py', ci_text))

    def test_cascade_vocabulary_and_bridge_exemptions(self):  # terminology-guard: allow
        self.assertFalse(active_path(Path('docs/BRIDGE_NODE_STUDY.md')))  # terminology-guard: allow
        allowed = 'Podman bridge; bridge network; network bridge; internal bridge.\n'  # terminology-guard: allow
        self.assertEqual(violations('tools/podman_e2e/topology.py', allowed), [])
        self.assertEqual(violations('docs/guide.md', 'Bridge node\n'), [('docs/guide.md', 1, 'Bridge')])  # terminology-guard: allow
        self.assertEqual(violations('openspec/specs/cascade-routing/spec.md', 'Мост трафика.\n'), [('openspec/specs/cascade-routing/spec.md', 1, 'Мост')])  # terminology-guard: allow


if __name__ == '__main__':
    unittest.main()
