"""Исходные ожидания ячейки, независимые от ответов целей."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import uuid

from tools.verify_distribution import parse_json

ROOT = Path(__file__).resolve().parents[2]


def write_record(path: Path, record: dict):
    write_text(path, json.dumps(record, ensure_ascii=False, sort_keys=True, allow_nan=False))


def write_text(path: Path, text: str):
    with tempfile.NamedTemporaryFile(dir=path.parent, mode='w', encoding='utf-8', delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(text)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, path)
            descriptor = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        finally:
            temporary.unlink(missing_ok=True)


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT, text=True).strip()


def preparation_context(plan, product):
    harness = git('rev-parse', 'HEAD')
    source = product['product_commit']
    context = {
        'source_commit': source, 'source_tree': git('rev-parse', '--verify', source + '^{tree}'),
        'harness_commit': harness, 'harness_tree': git('rev-parse', 'HEAD^{tree}'),
        'delivery': product, 'identity_source': plan['identity_source'],
        'inputs': {name: hashlib.sha256((ROOT / 'tests/cases' / name).read_bytes()).hexdigest()
                   for name in ('catalog.yaml', 'matrix.yaml', 'traceability.yaml', 'behaviors.yaml')},
    }
    if git('status', '--porcelain', '--untracked-files=all'):
        raise ValueError('Перед фиксацией ревизий требуется чистое дерево Git')
    if context['identity_source'] == 'github':
        run = os.environ.get('GITHUB_RUN_ID', '')
        attempt = os.environ.get('GITHUB_RUN_ATTEMPT', '')
        campaign = os.environ.get('GOWAVE_E2E_CAMPAIGN_ID')
        if (os.environ.get('GITHUB_ACTIONS') != 'true' or not run.isdecimal() or not attempt.isdecimal()
                or campaign != f'{run}-{attempt}'):
            raise ValueError('Для github нужны данные запуска и независимая запись подготовки')
        context.update(ci_run_id=run, ci_run_attempt=attempt, campaign_id=campaign)
    return context


def preparation(plan, product, trusted):
    context = preparation_context(plan, product)
    if context['identity_source'] == 'github':
        if trusted is None or parse_json(trusted.read_bytes()) != context:
            raise ValueError('Запуск не совпадает с доверенной подготовкой')
    else:
        if trusted is not None:
            raise ValueError('Локальный запуск не принимает запись подготовки GitHub')
        context.update(campaign_id='local-' + uuid.uuid4().hex, ci_run_id=None, ci_run_attempt=None)
    return context


def freeze(plan, context, output):
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    common = {key: value for key, value in plan.items() if key != 'cells'}
    write_record(output / 'preparation.json', context)
    cells = []
    for cell in plan['cells']:
        path = output / cell['distribution']
        path.mkdir(mode=0o700)
        expected = {**common, **context, **cell, 'schema': 'expected-execution/v1',
                    'run_id': 'acceptance-' + uuid.uuid4().hex}
        write_record(path / 'expected-execution.json', expected)
        cells.append((path, expected))
    return cells


def inspect_cell(path, cell, inspect):
    if inspect is None:
        observation = {'missing': {s['step_id']: 'Среда не подключена' for s in cell['steps']},
                       'facts': {}, 'cleanup': 'NOT_RUN'}
    else:
        observation = inspect(cell, cell['run_id'])
    missing = observation['missing']
    outcomes = {}
    for step in cell['steps']:
        key = step['step_id']
        blocked = [dep for dep in step['depends_on'] if outcomes[dep]['status'] != 'READY']
        if blocked:
            outcomes[key] = {'status': 'BLOCKED', 'dependencies': blocked}
        elif key in missing:
            outcomes[key] = {'status': 'INCOMPLETE', 'reason': missing[key]}
        else:
            outcomes[key] = {'status': 'READY'}
    ready = not missing and observation['cleanup'] == 'PASS'
    write_record(path / 'preflight.json', {'schema': 'acceptance-preflight/v1', 'run_id': cell['run_id'],
                                          'status': 'READY' if ready else 'INCOMPLETE',
                                          'steps': outcomes, **observation})
    return ready
