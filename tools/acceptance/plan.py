"""Планирование по реестру без доступа к целям."""
from collections import defaultdict
from graphlib import TopologicalSorter
import math


def build_plan(load_registry, args):
    profile = args.profile
    diagnostic = profile == 'diagnostic'
    release = profile == 'release'
    environment = args.environment or ('qemu' if release else 'podman')
    identity = args.identity_source or ('github' if release else 'local')
    if args.reuse is not None and (not args.reuse.strip() or environment not in ('podman', 'qemu')):
        raise ValueError('Повторное состояние требует ID запуска Podman или снимка QEMU')
    keep_hours = getattr(args, 'keep_hours', None)
    if keep_hours is not None and (profile != 'diagnostic' or environment != 'qemu'
                                   or not math.isfinite(keep_hours) or keep_hours <= 0):
        raise ValueError('Срок удержания снимка QEMU задаётся только для местной диагностики')
    if not diagnostic:
        if args.only is not None or args.reuse is not None:
            raise ValueError('Полный профиль несовместим с --only и --reuse')
        if (environment, identity) != (('qemu', 'github') if release else ('podman', 'local')):
            raise ValueError('Среда или источник идентичности несовместимы с профилем')
        if release and args.distribution is not None:
            raise ValueError('План release охватывает все четыре ОС; нельзя ограничить состав')
        if not release and args.distribution not in (None, 'debian-13'):
            raise ValueError('Для development требуется Debian 13')
    registry = load_registry()
    systems = sorted(registry['aio'])
    if not release:
        systems = [args.distribution or 'debian-13']
        if systems[0] not in registry['aio']:
            raise ValueError(f'Неизвестная ОС: {systems[0]}')
    if environment == 'live-vps' and identity != 'local':
        raise ValueError('Для live-vps нужен локальный оператор')
    selected = [] if args.only is None else list(dict.fromkeys(x.strip() for x in args.only.split(',')))
    if '' in selected:
        raise ValueError('Пустой ID в --only')
    pilot = any(key.startswith('pilot/') for key in selected)
    if pilot and (len(selected) != 1 or environment not in ('podman', 'qemu')):
        raise ValueError('Пилот запускается отдельно на одноразовой паре Podman или QEMU')
    steps = {}
    excluded = []
    for item in registry['transitions']:
        profiles = item['profiles']
        if profiles == ['static'] or (profiles == ['diagnostic'] and not pilot and item['id'] not in selected):
            continue
        if profiles == ['live-vps'] and environment != 'live-vps':
            reason = 'Нужна публичная сеть собственных VPS'
        elif profiles == ['release', 'diagnostic'] and environment != 'qemu':
            reason = 'Нужна холодная загрузка с диска гостевой ОС'
        else:
            steps[item['id']] = {**item, 'journey_ids': [], 'matrix': []}
            continue
        excluded.append({'step_id': item['id'], 'owner': item['owner'], 'reason': reason})

    index = defaultdict(set)
    diagnostic_paths = {step['diagnostic_journey']: key for key, step in steps.items()
                        if diagnostic and 'diagnostic_journey' in step}
    for row in registry['observations']:
        key = diagnostic_paths.get(row['journey_id'], row['transition'])
        if key not in steps:
            continue
        step = steps[key]
        journey = row['journey_id']
        index[journey].add(key)
        if journey not in step['journey_ids']:
            step['journey_ids'].append(journey)
        for combination in row['conditions'].get('matrix_tuples', []):
            if combination not in step['matrix']:
                step['matrix'].append(combination)
        if journey == 'LOCAL-01':
            step['isolation'] = {'disposable': True, 'empty_home': True, 'inherit_agent': False,
                                 'production_credentials': False}
    for key, step in steps.items():
        index[key].add(key)
        if not step['journey_ids']:
            step['journey_ids'].append(step['action'] if step['owner'] == 'recovery' else key)
        step['step_id'] = key
        if key == 'aio/install' and environment == 'podman':
            step['legacy_observations'] = ['AIO-INSTALL', 'AIO-01', 'DIST-RUNTIME']
    unknown = set(selected) - index.keys()
    if unknown:
        raise ValueError(f'Неизвестные или неприменимые ID: {sorted(unknown)}')
    required = set().union(*(index[name] for name in selected)) if selected else set(steps)
    pending = list(required)
    while pending:
        key = pending.pop()
        for dep in steps[key]['depends_on']:
            if dep not in steps:
                raise ValueError(f'{key}: недоступна зависимость {dep}')
            if dep not in required:
                required.add(dep)
                pending.append(dep)
    catalog = {}
    if any(key.startswith('protocols/') for key in required):
        for step in steps.values():
            if not step['matrix']:
                continue
            for journey in step['journey_ids']:
                if journey in catalog:
                    raise ValueError(f'{journey}: повторная привязка матрицы')
                catalog[journey] = step
        for key in required:
            if key.startswith('protocols/'):
                steps[key]['protocol_catalog'] = catalog
    order_predecessors = {key: set() for key in required}
    for key in required:
        for successor in steps[key].get('ordered_successors', ()):
            if successor in required:
                order_predecessors[successor].add(key)
    graph = {
        key: set(steps[key]['depends_on']) | order_predecessors[key]
        for key in required
    }
    ordered = [steps[key] for key in TopologicalSorter(graph).static_order()]
    return {
        'schema': 'acceptance-plan/v1', 'profile': profile, 'environment': environment,
        'identity_source': identity, 'selection_mode': 'selected' if diagnostic else 'full',
        'only': selected, 'state_origin': 'reused' if args.reuse else 'fresh',
        'distribution_kind': 'runtime-archive' if args.runtime_archive else 'checkout',
        'cells': [{**{'distribution': name, 'steps': [dict(step) for step in ordered]},
                   **({'keep_hours': keep_hours} if keep_hours is not None else {}),
                   **({'reuse': args.reuse} if args.reuse is not None and environment == 'qemu' else {})}
                  for name in systems],
        'not_applicable': excluded if not selected else [],
    }
