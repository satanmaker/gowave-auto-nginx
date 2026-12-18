#!/usr/bin/env python3
"""Check canonical vocabulary independently of the test suite (Python 3.10+)."""

import argparse
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
# Hex escapes keep definitions readable by this checker and its predecessor.
# Only this module's explicitly marked definition lines gain the local permission.
PATTERNS = (
    re.compile(r'mas\x74er|wor\x6ber|de\x63oy|camou\x66lage', re.IGNORECASE),  # terminology-guard: allow
    re.compile(r'cover[ _-]*ap\x65x|static[ _-]+co\x76er|XTLS[ _-]+domain|домен\s+XTLS|VLESS-X\x54LS', re.IGNORECASE),  # terminology-guard: allow
    re.compile(r'\b(?:вор\u043aер\w*|уз\u0435л\w*|уз\u043b\w*|каму\u0444ляж\w*|заглу\u0448(?:к\w*|ек)|маски\u0440овочн\w*|ап\u0435кс\w*|ма\u0441тер\w*)', re.IGNORECASE),  # terminology-guard: allow
    re.compile(r'\b(?:bri\x64ge\w*|мо\u0441т\w*)\b', re.IGNORECASE),  # terminology-guard: allow
)
WIZARD = re.compile(r'\bма\u0441тер(?:а|у|ом|е)? настройки\b', re.IGNORECASE)  # terminology-guard: allow
START = '<!-- terminology-guard: allow-legacy-list-start -->'
END = '<!-- terminology-guard: allow-legacy-list-end -->'
INLINE = '<!-- terminology-guard: allow -->'
PYTHON_INLINE = '# terminology-guard: allow'
FROZEN = {'docs/DE\x43OY_ROTATION_EVALUATION.md', 'docs/BRI\x44GE_NODE_STUDY.md', 'TECHNICAL_AUDIT.md', 'XRAY_CORE_PIN_SWAP_STUDY.md'}  # terminology-guard: allow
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
    '--wor\x6ber-class', '--wor\x6ber-suite', '--wor\x6ber-result', '--wor\x6ber-dir',  # terminology-guard: allow
    'WOR\x4bER_CLASS_TIMEOUT_SECONDS', '_run_wor\x6ber_class', 'gowave-ci-wor\x6bers-',  # terminology-guard: allow
    'PARALLEL WOR\x4bER FAILURES', 'Wor\x6ber timed out', 'wor\x6ber produced no result file',  # terminology-guard: allow
)
SCAN_BASES = (
    'modules', 'assets', 'tests', 'tools', 'docs', 'openspec/specs',
    'packaging', '.github/workflows', '.github/actions', '.agents/skills',
)


def active_path(path: Path) -> bool:
    """Select the same active paths as the original vocabulary check."""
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


def violations(path: str | Path, text: str) -> list[tuple[str, int, str]]:
    """Return relative file, one-based line and offending token."""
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
        if (test or name == 'tools/terminology_guard.py') and line.rstrip().endswith(PYTHON_INLINE):
            continue
        clean = WIZARD.sub('', line)
        for token in TECHNICAL:
            clean = clean.replace(token, '')
        if name in POOL_PATHS:
            for token in POOL_TOKENS:
                clean = clean.replace(token, '')
            # Keep registry class names checked; only execution-pool prose and
            # dispatch identifiers outside the registry have this permission.
            if not (name == 'tests/run_ci.py' and in_suites):
                for token in ('wor\x6ber', 'Wor\x6ber', 'WOR\x4bER', 'mas\x74er', 'Mas\x74er', 'MAS\x54ER'):  # terminology-guard: allow
                    clean = clean.replace(token, '')
        if name == 'tools/live_vps/config.py':
            clean = clean.replace('"mas\x74er"', '').replace("'mas\x74er'", '')  # terminology-guard: allow
        for pattern in PATTERNS:
            result.extend((name, number, match.group()) for match in pattern.finditer(clean))
    if opened is not None:
        result.append((name, opened, 'unclosed exemption'))
    return result


def scan(root: Path) -> list[tuple[str, int, str]]:
    """Read all selected files, including untracked active files."""
    paths = []
    for base in SCAN_BASES:
        paths.extend(path for path in (root / base).rglob('*') if path.is_file())
    paths.extend(path for path in root.iterdir() if path.is_file())
    found = []
    for path in sorted(set(paths)):
        relative = path.relative_to(root)
        if active_path(relative):
            found.extend(violations(relative, path.read_text(encoding='utf-8')))
    return found


def self_check() -> None:
    """Exercise real files through child CLI processes, without test imports."""
    forbidden = 'wor\x6ber'
    cases = (
        ('active prose', {'docs/guide.md': forbidden + '\n'}, 'docs/guide.md:1: ' + forbidden),
        ('local list', {'docs/GLOSSARY.md': START + '\n' + forbidden + '\n' + END + '\nCanonical prose.\n'}, None),
        ('surrounding prose', {'docs/GLOSSARY.md': START + '\n' + forbidden + '\n' + END + '\n' + forbidden}, 'docs/GLOSSARY.md:4: ' + forbidden),
        ('local inline', {'docs/guide.md': forbidden + ' ' + INLINE + '\n' + forbidden}, 'docs/guide.md:2: ' + forbidden),
        ('technical and frozen', {**{path: forbidden for path in FROZEN}, 'docs/research/old.py': forbidden, 'openspec/changes/example/tasks.md': forbidden, 'docs/TRIAGE-example.md': forbidden, 'docs/NETBIRD_example.md': forbidden, 'modules/nginx.sh': '\n'.join(TECHNICAL)}, None),
        ('test inline', {'tests/example.py': forbidden + ' ' + PYTHON_INLINE}, None),
        ('product inline refused', {'modules/example.py': forbidden + ' ' + PYTHON_INLINE}, 'modules/example.py:1: ' + forbidden),
        ('pool', {'tests/test_run_ci_parallel.py': '\n'.join(POOL_TOKENS)}, None),
        ('registry', {'tests/run_ci.py': 'SUITES = {\n"' + forbidden + '"\n}\n'}, 'tests/run_ci.py:2: ' + forbidden),
        ('unclosed', {'docs/guide.md': START}, 'docs/guide.md:1: unclosed exemption'),
        ('unmatched', {'docs/guide.md': END}, 'docs/guide.md:1: unmatched exemption end'),
        ('nested', {'docs/guide.md': START + '\n' + START + '\n' + END}, 'docs/guide.md:2: nested exemption'),
        ('own marker stays local', {'tools/terminology_guard.py': forbidden + ' ' + PYTHON_INLINE + '\n' + forbidden}, 'tools/terminology_guard.py:2: ' + forbidden),
    )
    for label, files, expected in cases:
        with tempfile.TemporaryDirectory(prefix='gowave-terminology-') as directory:
            root = Path(directory)
            for name, text in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding='utf-8')
            child = subprocess.run(
                [sys.executable, '-m', 'tools.terminology_guard', '--root', str(root)],
                cwd=ROOT, capture_output=True, text=True, timeout=30,
            )
            if expected is None:
                passed = child.returncode == 0
            else:
                passed = child.returncode == 1 and expected in child.stdout
            if not passed:
                raise RuntimeError(f'{label}: exit={child.returncode}\n{child.stdout}{child.stderr}')
    print(f'TERMINOLOGY SELF-CHECK: PASS ({len(cases)} real-file CLI scenarios)')


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT, help='repository root to scan (default: this checkout)')
    parser.add_argument('--self-check', action='store_true', help='also run isolated real-file CLI scenarios')
    args = parser.parse_args(argv)
    try:
        if args.self_check:
            self_check()
        found = scan(args.root.resolve())
    except (OSError, UnicodeError, RuntimeError, subprocess.SubprocessError) as error:
        print(f'TERMINOLOGY: ERROR: {error}', file=sys.stderr)
        return 2
    for path, line, term in found:
        print(f'{path}:{line}: {term}')
    print(f'TERMINOLOGY: {"FAIL" if found else "PASS"} ({len(found)} violations)')
    return 1 if found else 0


if __name__ == '__main__':
    sys.exit(main())
