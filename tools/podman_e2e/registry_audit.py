"""Статическая сверка ведомости, без импорта пользовательских историй."""
from __future__ import annotations

import ast
import re
from collections import Counter
from graphlib import CycleError, TopologicalSorter
from pathlib import Path

from . import groups
from .acceptance_transitions import BACKUPS


COMMAND = re.compile(r'\b(?:podman\s+(?:exec|run|start|stop)|qemu-system-\S+|ssh\s+-\w+|virsh\s+\w+)', re.I)
ENVIRONMENT = re.compile(r'(^|\.)(podman_e2e|live_vps|environments|adapters|qemu|podman|systemd)(\.|$)')


def layers(root: Path) -> None:
    files = [root / 'tools/podman_e2e/acceptance_transitions.py']
    for folder in ('tools/acceptance', 'tests/acceptance', 'tools/stories'):
        for path in (root / folder).rglob('*.py'):
            if not {'environments', 'adapters'}.intersection(path.relative_to(root / folder).parts):
                files.append(path)
    for path in files:
        tree = ast.parse(path.read_text(encoding='utf-8'), filename=str(path))
        for node in ast.walk(tree):
            place = f'{path.relative_to(root)}:{getattr(node, "lineno", 1)}'
            if isinstance(node, (ast.ImportFrom, ast.Import)):
                module = getattr(node, 'module', '') or ''
                for name in node.names:
                    if ENVIRONMENT.search(f'{module}.{name.name}'):
                        raise ValueError(f'{place}: импорт среды {module}.{name.name}')
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and COMMAND.search(node.value):
                raise ValueError(f'{place}: прямая команда среды')
            if isinstance(node, (ast.List, ast.Tuple)):
                words = ' '.join(n.value for n in node.elts if isinstance(n, ast.Constant) and isinstance(n.value, str))
                if COMMAND.search(words):
                    raise ValueError(f'{place}: прямой вызов среды')
            if isinstance(node, ast.Compare) and 'stories' in path.parts:
                if any(isinstance(n, ast.Constant) and n.value in ('podman', 'qemu', 'live-vps') for n in ast.walk(node)):
                    raise ValueError(f'{place}: выбор по имени среды')


def identities(rows: list[dict]) -> Counter:
    return Counter((row['id'], row['source'], row['observation']) for row in rows)


def audit(root: Path, expected: Counter, rows: list[dict], steps: list[dict]) -> None:
    layers(root)
    actual = identities(rows)
    if actual != expected:
        raise ValueError(f'изменился состав привязок: {next(iter((expected - actual) or (actual - expected)))[:2]}')
    graph = {}
    owners = {}
    by_id = {}
    initial = {'clean-aio', 'clean-panel', 'source', 'public-targets', 'guest-disk'}
    for step in steps:
        key = step['id']
        start = step['input_state']
        if key in graph or not step['owner']:
            raise ValueError(f'{key}: повтор ID или отсутствует владелец')
        if COMMAND.search(step['action']):
            raise ValueError(f'{key}: команда среды вместо пользовательского действия')
        promise = start, step['action'], step['observation']
        if owners.setdefault(promise, step['owner']) != step['owner']:
            raise ValueError(f'{key}: второй владелец {step["owner"]} при {owners[promise]}')
        graph[key] = step['depends_on']
        by_id[key] = step
    for key, state in [('aio/install', 'clean-aio'), ('panel/install', 'clean-panel')]:
        if by_id.get(key, {}).get('input_state') != state:
            raise ValueError(f'{key}: требуется собственный чистый вход {state}')
    for state in ('local-proven', 'expanded'):
        for case in BACKUPS:
            key = f'{state}/{case}'
            step = by_id.get(key, {})
            if step.get('input_state') != state or step.get('output_state') != state:
                raise ValueError(f'{key}: потерян переход восстановления {state}')
    try:
        order = list(TopologicalSorter(graph).static_order())
    except CycleError as error:
        raise ValueError(f'цикл зависимостей: {error}') from error
    for key in order:
        if key not in graph:
            raise ValueError(f'{key}: нет перехода зависимости')
        state = by_id[key]['input_state']
        if state not in initial and not any(by_id[d]['output_state'] == state for d in graph[key]):
            raise ValueError(f'{key}: недостижимый вход {state}')
    for row in rows:
        key = row.get('transition')
        if not key or key not in by_id or row['owner'] != by_id[key]['owner']:
            raise ValueError(f'{row["source"]}: нет однозначной привязки {key}')
    for topology, state in [('aio', 'local-proven'), ('multi-node', 'expanded')]:
        for case in groups.required_ids(groups.RECOVERY, topology):
            found = [r for r in rows if r.get('recovery') == topology and r['id'] == case]
            if topology == 'aio' and any(r['transition'] not in graph['remote/add-first'] for r in found):
                raise ValueError(f'{case}: расширение не ждёт восстановления AIO')
            if not found or any(by_id[r['transition']]['input_state'] != state for r in found):
                raise ValueError(f'{topology}/{case}: требуется восстановление в {state}')
