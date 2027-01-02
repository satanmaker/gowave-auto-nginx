"""Проверки записанных файлов и выбор аудитов по новым изменениям."""

import os
import re
import runpy
import subprocess
import sys
import tempfile
from pathlib import Path

from . import privacy
from .events import Decision, Event
from .state import session


def copy_notices(root, path, text, replacement):
    helper = Path(__file__).resolve().parents[2] / 'skills/bash-change/scripts/payload_copies.py'
    copies = runpy.run_path(str(helper))['copies']
    ranges = []
    if replacement:
        for hit in re.finditer(re.escape(replacement), text):
            first = text.count('\n', 0, hit.start()) + 1
            ranges.append((first, first + replacement.rstrip('\n').count('\n')))
    groups = {}
    changed = set()
    for file, start_line, end_line, name, body in copies(root):
        groups.setdefault(name, []).append((file, start_line, body))
        if file == path and (not ranges or any(a <= end_line and b >= start_line for a, b in ranges)):
            changed.add(name)
    for name in sorted(changed):
        rows = groups[name]
        if len({body for _, _, body in rows}) > 1:
            locations = ', '.join(f'{file.relative_to(root)}:{line}' for file, line, _ in rows)
            yield f'Расходятся копии {name}: {locations}'


def diagnostics(root, path, replacement):
    if path.suffix == '.py':
        with tempfile.TemporaryDirectory() as cache:
            result = subprocess.run([sys.executable, '-I', '-X', f'pycache_prefix={cache}', '-m', 'py_compile', str(path)],
                                    capture_output=True, timeout=5)
            if result.returncode:
                yield 'Ошибка py_compile'
    elif path.suffix == '.sh':
        result = subprocess.run(['bash', '-n', str(path)], capture_output=True, timeout=4,
                                env={'PATH': os.defpath})
        if result.returncode:
            yield 'Ошибка bash -n'
        text = path.read_text(errors='replace')
        rel = path.relative_to(root)
        product = len(rel.parts) == 1 or rel.parts[0] in ('modules', 'assets')
        first = next((line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith('#')), '')
        if product and not re.fullmatch(r'set -Eeuo pipefail\s*(?:#.*)?', first):
            yield 'Нет set -Eeuo pipefail'
        if re.search(r'(?m)^\s*trap\s+.*\bRETURN\b', text):
            yield 'Замените trap RETURN на track_temp_dir'
        if product:
            yield from copy_notices(root, path, text, replacement)


def after(event: Event) -> Decision:
    root = event.root
    path = (root / event.path).resolve()
    if not path.is_relative_to(root) or not path.is_file() or path.is_relative_to(root / 'artifacts'):
        return Decision('pass')
    rel = str(path.relative_to(root))
    messages = []
    try:
        messages.extend(f'{rel}: {msg}' for msg in diagnostics(root, path, event.replacement))
        content = event.replacement
        if content is None:
            content = path.read_text(errors='replace')
        categories = privacy.markers(content, privacy.accounts())
        if categories:
            messages.append(f"{rel}: личные данные ({', '.join(categories)})")
    except (OSError, subprocess.TimeoutExpired):
        messages.append(f'{rel}: проверка не завершена')
    with session(event) as state:
        dirty = state.setdefault('dirtyFiles', [])
        if rel not in dirty:
            dirty.append(rel)
    return Decision('notify', '\n'.join(dict.fromkeys(messages))) if messages else Decision('pass')


def changed_files(root, state):
    dirty = set(state.pop('dirtyFiles', []))
    state['dirtyFiles'] = []
    result = subprocess.run(['git', '--no-optional-locks', 'status', '--porcelain', '-z', '-uall', '--no-renames'],
                            cwd=root, capture_output=True, timeout=4)
    current = set(dirty)
    if not result.returncode:
        current.update(os.fsdecode(row[3:]) for row in result.stdout.split(b'\0') if row and not row[3:].startswith(b'artifacts/'))
    previous = state.get('lastAuditedSignatures', {})
    signatures = {}
    for rel in current:
        try:
            info = (root / rel).lstat()
            signatures[rel] = [info.st_mtime_ns, info.st_size]
        except FileNotFoundError:
            signatures[rel] = []
        if previous.get(rel) != signatures[rel]:
            dirty.add(rel)
    state['lastAuditedSignatures'] = signatures
    return dirty


def audits(files):
    if any(not f.startswith('artifacts/') for f in files):
        yield 'tools.privacy_guard'
    if any(f.endswith(('.md', '.py', '.sh', '.yaml', '.yml')) for f in files):
        yield 'tools.terminology_guard'
    if any(f.startswith('README') or f in ('AGENTS.md', 'CONTRIBUTING.md') for f in files):
        yield 'tools.readme_audit'
    if any(f.startswith('.github/') for f in files):
        yield 'tools.ci_audit'
    if any(f.startswith(('tests/', 'tools/', '.agents/')) for f in files):
        yield 'tools.mock_audit'
