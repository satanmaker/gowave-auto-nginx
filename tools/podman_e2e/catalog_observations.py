"""Исходные обещания каталога, не результаты выполнения приёмки."""
from __future__ import annotations

import ast
import re
from collections import defaultdict
from pathlib import Path

import yaml

from . import catalog, groups, trace
from .result_v2 import AIO_ACCESS_IDS


class _Row(dict):
    source: str


class _Loader(getattr(yaml, 'CSafeLoader', yaml.SafeLoader)):
    """Оставить номера строк на записях, не меняя содержимое YAML."""

    def mapping(self, node):
        row = _Row()
        row.source = f'{self.path}:{node.start_mark.line + 1}'
        yield row
        row.update(self.construct_mapping(node))


_Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _Loader.mapping)


def _read(root: Path, name: str) -> _Row:
    path = f'tests/cases/{name}.yaml'
    loader = _Loader((root / path).read_text(encoding='utf-8'))
    loader.path = path
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()


def _spec(root: Path, path: str) -> dict:
    """Сохранять условие и действие из того сценария, а не всего пути."""
    result = {}
    for scenario in catalog.parse_live_spec(root / path):
        result[scenario.requirement, scenario.title] = scenario.assertion
    return result


def _action(assertion: str) -> tuple[str, str, str]:
    parts = re.split(r'\*\*(GIVEN|WHEN|THEN|AND)\*\*', assertion)
    clauses = defaultdict(list)
    phase = 'GIVEN'
    for keyword, text in zip(parts[1::2], parts[2::2]):
        if keyword != 'AND':
            phase = keyword
        clauses[phase].append(text.strip())
    return tuple(' '.join(clauses[key]) for key in ('GIVEN', 'WHEN', 'THEN'))


def _declarations(root: Path) -> dict:
    """Место вызова Case, включая общий конструктор для строк матрицы."""
    declarations = {}
    for topology, module in catalog.DRIVER_MODULES.items():
        path = f'tools/podman_e2e/{module.name}'
        tree = ast.parse((root / path).read_text(encoding='utf-8'))
        names = catalog._string_constants(tree)
        imports = catalog._imported_modules(tree)
        for call in catalog._case_nodes(tree):
            first = call.args[0]
            if isinstance(first, ast.Constant):
                key = first.value
            elif isinstance(first, ast.Name) and first.id in names:
                key = names[first.id]
            elif isinstance(first, ast.Attribute) and isinstance(first.value, ast.Name):
                sibling = imports[first.value.id]
                target = root / 'tools' / 'podman_e2e' / f'{sibling}.py'
                key = catalog._string_constants(ast.parse(target.read_text(encoding='utf-8')))[first.attr]
            else:
                key = catalog._case_callable(call.args[2])
                if (module.stem, key) not in catalog.MATRIX_DRIVEN_BUILDERS:
                    raise ValueError(f'{path}:{call.lineno}: неизвестное объявление {ast.unparse(first)}')
            declarations[topology, key] = f'{path}:{call.lineno}'
    return declarations


def _roles(topology: str, case_id: str, area: str) -> list[str]:
    roles = ['operator', 'panel']
    if topology != 'panel-only':
        roles.append('local-node')
    if topology == 'multi-node' or case_id.startswith(('PO-SQUAD', 'PO-CASCADE')):
        roles.append('remote-node-1')
    if case_id.startswith('PO-CASCADE'):
        roles.append('remote-node-2')
        if 'FANOUT' in case_id or case_id in ('PO-CASCADE-DIRECT', 'PO-CASCADE-AUTO', 'PO-CASCADE-SHARED'):
            roles.append('remote-node-3')
    if area in ('data-plane', 'subscription-representations', 'cover', 'network-policy'):
        roles.append('client')
    if area == 'data-plane':
        roles.append('receiver')
    if area == 'tls-dns-acme':
        roles.append('dns-observer')
    return roles


def _trace_rows(root: Path, table: dict, matrix: dict) -> dict:
    """Не склеивать разные сценарии или сочетания одного и того же шага."""
    spec = _spec(root, table['spec'])
    rows = defaultdict(list)
    obligations = {item['path']: item.source for item in table['behaviour_obligations']}
    for section in table['requirements']:
        for row in section['scenarios']:
            row['requirement'] = section['requirement']
            row['assertion'] = spec[row['requirement'], row['scenario']]
            row['spec'] = table['spec']
    scenarios = [item for section in table['requirements'] for item in section['scenarios']]
    for row in scenarios + table['journeys_by_requirement'] + table['behaviours']:
        if declaration := row.get('declares'):
            path = declaration['path']
            value, found = trace.resolve_declaration(path, matrix)
            if not found:
                raise ValueError(f'{row.source}: matrix.yaml: {path}')
            row['declares'] = dict(declaration)
            row['matrix_value'] = value
            row['obligation'] = obligations.get(path)
        for ref in row['journeys']:
            for step in ref['steps']:
                for topology in ref['topologies']:
                    rows[ref['id'], step, topology].append({
                        'source': row.source, 'binding': ref.source,
                        **{key: value for key, value in row.items() if key != 'journeys'},
                    })
    return rows


def observations(root: Path) -> list[dict]:
    """Привязки прежних ID. Несколько привязок не означают несколько запусков."""
    document = _read(root, 'catalog')
    cases = {case['id']: case for case in document['cases']}
    matrix = _read(root, 'matrix')
    table = _read(root, 'traceability')
    traces = _trace_rows(root, table, matrix)
    contracts = defaultdict(list)
    for contract in table['shared_contracts']:
        for case_id in contract['cases']:
            contracts[case_id].append({'id': contract['id'], 'source': contract.source})
    scenarios = {(row['requirement'], row['scenario']): row
                 for row in _read(root, 'scenarios')['environments']}
    behaviors = {}
    for row in _read(root, 'behaviors')['behaviors']:
        for kind in ('cases', 'error_paths'):
            for case_id in row[kind]:
                behaviors[case_id] = (row, kind)
    promotions = _read(root, 'promotions')
    promoted = {row['id']: row for row in promotions['promotions']}
    checks = _read(root, 'gates')['checks']
    inventory = defaultdict(list)
    for row in _read(root, 'check-inventory')['entries']:
        inventory[row['path'], row['location'].split(':', 1)[0]].append({
            'source': row.source, 'id': row['id'], 'location': row['location'],
            'fingerprint': row['fingerprint'],
        })
    declarations = _declarations(root)
    inbounds = {item['id']: item for item in matrix['inbounds']}
    clients = {item['id']: item for item in matrix['clients']}
    records = []
    for section in table['requirements']:
        for row in section['scenarios']:
            if row['journeys']:
                continue
            for audit in row['audits']:
                declaration = trace.AUDITS[audit]
                records.append({
                    'source': row.source, 'id': audit, 'journey_id': audit, 'step_id': audit,
                    'owner': declaration.get('target', audit), 'input': declaration['command'],
                    'observation': row['assertion'], 'evidence': ['exit_code', 'diagnostics'],
                    'conditions': {'environment': 'static', 'trace': row},
                    'gap': 'Статическая сверка не подтверждает работу стенда.',
                    'roles': ['operator'], 'transfer': 'preserve', 'depends_on': [],
                    'links': {'declaration': declaration.get('target', audit),
                              'inventory': inventory[declaration.get('target', audit), 'audit'],
                              'gates': [gate.source for gate in checks if gate['name'] in row['jobs']]},
                })
    for case_id, case in cases.items():
        behavior, kind = behaviors[case_id]
        links = {'catalog': case.source, 'behaviors': behavior.source,
                 'promotions': promotions['criteria'].source}
        if case_id in promoted:
            links['promotions'] = promoted[case_id].source
        if case['live_scenario']:
            scenario = scenarios[case['requirement'], case['live_scenario']]
            links.update(scenarios=scenario.source, live_spec=document['live_spec'])
            if any(scenario.get(key) != case.get(key)
                   for key in ('environment', 'partial_split', 'live_only_reason')):
                raise ValueError(f'{scenario.source}: {case_id}: расхождение с {case.source}')
        for topology in case['drivers'] or case['topology']:
            driver = case['drivers'].get(topology, {})
            successor = driver.get('case', case_id)
            owner = driver.get('driver', case['requirement'])
            source_links = {**links, 'matrix': matrix['topologies'][topology].source}
            entries = []
            gap = case.get('partial_split') or case.get('live_only_reason') or ''
            if driver:
                module, function = owner.split(':', 1)
                key = function if (module, function) in catalog.MATRIX_DRIVEN_BUILDERS else successor
                source_links['declaration'] = declarations[topology, key]
                entries = inventory[f'tools/podman_e2e/{module}.py', function]
                if not entries:
                    gap += f' Нет прямой записи check-inventory для {owner}.'
            else:
                gap += ' Нет исполнителя в каталоге Podman.'
            gates = [{'source': gate.source, 'name': gate['name'], 'group': gate['group']}
                     for gate in checks if gate['topology'] == topology and driver
                     and (not gate['group'] or successor in groups.required_ids(gate['group'], topology))]
            for step in case['steps']:
                target = step if successor == case_id else cases[successor]['steps'][0]
                bindings = list(traces.get((case_id, step['id'], topology), []))
                tuples = [{**item, 'inbound_source': inbounds[item['inbound']].source,
                           'client_source': clients[item['client']].source}
                          for item in step['matrix_tuples']]
                conditions = {
                    'topology': topology, 'state': case['state'], 'environment': case['environment'],
                    'gate': case['gate'], 'path': kind, 'behavior': behavior['name'],
                    'promotion_target': case['promotion_target'], 'matrix_tuples': tuples,
                }
                if topology == 'aio' and driver:
                    conditions['part'] = 'access' if successor in AIO_ACCESS_IDS else 'lifecycle'
                # Один запуск клиента, но разные стороны наблюдения.
                for item in tuples:
                    profile = f"{item['client']} / {item['inbound']} / {item['node'] or 'local'}"
                    for promise, fields in (
                        ('Клиент использует выданный профиль', ('client', 'inbound', 'server', 'sni', 'transport')),
                        ('Пакеты пришли на выбранную ноду', ('ingress_intended_matched', 'ingress_other_matched')),
                        ('Получатель подтвердил передачу и выход', ('status', 'source_ip')),
                    ):
                        bindings.append({'behaviour': f'{promise}: {profile}',
                                         'fields': [key for key in fields if key in driver.get('evidence', [])]})
                for row in [{}, *bindings]:
                    given, action, expected = _action(row.get('assertion', case['assertion']))
                    label = row.get('behaviour') or row.get('reason') or expected or case['assertion']
                    if row.get('scenario'):
                        label = f"{row['scenario']}: {expected or row['assertion']}"
                    source = row.get('binding', step.source)
                    records.append({
                        'source': f'{source}#{topology}/{step["id"]}', 'id': case_id,
                        'journey_id': successor, 'step_id': target['id'], 'owner': owner,
                        'input': action or case['assertion'], 'observation': label,
                        'conditions': {**conditions, 'given': given, 'trace': row},
                        'evidence': row.get('fields', driver.get('evidence')) or [expected or label],
                        'gap': (gap + ' Нет сопоставленных результатов переноса.').strip(),
                        'roles': _roles(topology, case_id, behavior['area']),
                        'transfer': ('reference' if successor != case_id else
                                     'split' if case['environment'] == 'partial' else
                                     'direct' if driver else case['driver_status']),
                        'depends_on': target['depends_on'], 'topology': topology,
                        'links': {**source_links, 'step': step.source, 'successor': target.source,
                                  'gates': gates, 'inventory': entries, 'contracts': contracts[case_id]},
                    })
    return records
