"""Обязательства ячейки из выбранных переходов и объявленной матрицы, без доступа к целям."""


def _variants(matrix: dict):
    """Порядок сторон пары соответствует порядку nodes в матрице."""
    for name in ('aio', 'multi-node'):
        topology = matrix['topologies'][name]
        variants = topology.get('protocol_pack_pairs', topology['protocol_packs'])
        if not variants or len(set(variants)) != len(variants):
            raise ValueError(f'{name}: пустой список или повтор набора протоколов')
        for variant in variants:
            key = str(variant)
            packs = dict(zip(topology['nodes'], map(int, key.split('-')), strict=True))
            if not set(packs.values()) <= set(topology['protocol_packs']):
                raise ValueError(f'{name}/{key}: неизвестный набор протоколов')
            yield topology, key, packs


def _combinations(matrix: dict, topology: dict, packs: dict, steps: dict):
    for side, pack in packs.items():
        for inbound in matrix['inbounds']:
            if pack not in inbound['packs']:
                continue
            for client in matrix['clients']:
                if client.get('data_plane') is False:
                    continue
                fields = {'node': None if side == 'local' else side,
                          'inbound': inbound['id'], 'client': client['id']}
                journey = topology['case_id_pattern'].format(**fields)
                if journey not in steps:
                    continue
                step = steps[journey]
                fields.update(transport=inbound['transport'], security=inbound['security'],
                              path='direct', control='positive')
                if len(step['matrix']) != 1 or not fields.items() <= step['matrix'][0].items():
                    raise ValueError(f'{journey}: сочетание каталога расходится с матрицей')
                yield {**fields, 'journey_id': journey, 'step_id': step['step_id'],
                       'state': step['input_state'], 'protocol_pack': pack,
                       'client_version': matrix['product'][client['version_key']],
                       'client_sha256': client['artifact']['sha256']}


def protocol_combinations(matrix, topology, packs, key):
    vision = next(item['packs'] for item in matrix['inbounds'] if item['id'] == 'VISION')
    engines = [entry for entry in matrix['clients'] if entry.get('data_plane', True)]
    legacy = matrix['compatibility_xray']
    pins = {entry['id']: {'version': matrix['product'][entry['version_key']],
                          'sha256': entry['artifact']['sha256']} for entry in engines}
    pins[legacy['id']] = {'version': legacy['version'], 'sha256': legacy['artifact']['sha256']}
    for node, pack in packs.items():
        for inbound in matrix['inbounds']:
            if pack not in inbound['packs']:
                continue
            for client in engines:
                name = client['id']
                journey = topology['case_id_pattern'].format(node=node, inbound=inbound['id'], client=name)
                formats = [(name, 'xray-json' if name == 'xray' else 'mihomo', ('tcp', 'udp'))]
                if name == 'xray':
                    formats.append((name, 'base64', ('tcp',)))
                    if inbound['protocol'] in ('vless', 'trojan'):
                        formats.append((name, 'json', ('tcp',)))
                        formats.extend((legacy['id'], fmt, ('tcp',)) for fmt in legacy['consumes'])
                for engine, fmt, exchanges in formats:
                    pin = pins[engine]
                    for preset in ('create', 'split'):
                        if preset == 'split' and fmt == 'base64':
                            continue
                        for user in ('subject', 'control') if inbound['id'] == 'REALITY' else ('subject',):
                            for exchange in exchanges:
                                yield {'step_id': key, 'journey_id': journey, 'node': node, 'protocol_pack': pack,
                                       'panel_vision': packs.get('panel', packs.get('local')) in vision,
                                       'node_vision': packs.get('node') in vision, 'inbound': inbound['id'],
                                       'network': inbound['transport'], 'security': inbound['security'],
                                       'engine': engine, 'format': fmt, 'step': preset, 'user': user,
                                       'exchange': exchange, 'client_version': pin['version'],
                                       'client_sha256': pin['sha256']}


def _installations(cell: dict, matrix: dict, full: bool):
    steps = {step['step_id']: step for step in cell['steps']}
    bindings = {}
    for step in cell['steps']:
        if step['matrix']:
            for journey in step['journey_ids']:
                if journey in bindings:
                    raise ValueError(f'{journey}: повторная привязка матрицы')
                bindings[journey] = step

    covered = set()
    expanded = False
    for topology, key, packs in _variants(matrix):
        rows = list(_combinations(matrix, topology, packs, bindings))
        if full and len(rows) != topology['positive_case_counts'][key]:
            raise ValueError(f'{key}: неполный состав обязательных сочетаний')
        if not rows:
            continue
        covered.update(row['journey_id'] for row in rows)
        roles = ['aio']
        if 'node' in packs:
            # Реестр привязывает передачи пары к expanded, после добавления обеих нод.
            expanded = True
            roles.extend(['remote-node-1', 'remote-node-2'])
        yield 'aio/install', key, roles, rows
    if covered != bindings.keys():
        raise ValueError(f'Нет набора для историй: {sorted(bindings.keys() - covered)}')
    for key, entry in steps.items():
        if key.startswith('protocols/'):
            variant = key.split('/')[1]
            topology, _, packs = next(item for item in _variants(matrix) if item[1] == variant)
            catalog = list(_combinations(matrix, topology, packs, entry['protocol_catalog']))
            if len(catalog) != topology['positive_case_counts'][variant]:
                raise ValueError(f'{key}: неполная привязка к каталогу')
            bindings_by_id = {row['journey_id']: row['step_id'] for row in catalog}
            rows = list(protocol_combinations(matrix, topology, packs, key))
            if {row['journey_id'] for row in rows} != bindings_by_id.keys():
                raise ValueError(f'{key}: набор историй не соответствует каталогу')
            for row in rows:
                row['catalog_step_id'] = bindings_by_id[row['journey_id']]
            entry['protocol_catalog'] = bindings_by_id
            yield key, variant, ['aio', 'remote-node-1'] if '-' in variant else ['aio'], rows
        if key.startswith('subscriptions/pack-'):
            yield key, key.rsplit('-', 1)[1], ['aio'], []
        if key.startswith('installation/'):
            base = 'aio' if entry['input_state'] == 'clean-aio' else 'panel'
            yield key, None, [base, *(role for role in entry['roles'] if role.startswith('remote-node-'))], []
    if 'pilot/register' in steps:
        rows = []
        if 'pilot/remote-exit' in steps:
            client = next(item for item in matrix['clients'] if item['id'] == 'xray')
            inbound = next(item for item in matrix['inbounds'] if item['id'] == 'REALITY' and 1 in item['packs'])
            rows.append({'step_id': 'pilot/remote-exit', 'journey_id': 'pilot/remote-exit',
                         'state': steps['pilot/remote-exit']['input_state'], 'protocol_pack': 1,
                         'node': 'node', 'inbound': inbound['id'], 'client': client['id'],
                         'transport': inbound['transport'], 'security': inbound['security'],
                         'path': 'direct', 'control': 'positive',
                         'client_version': matrix['product'][client['version_key']],
                         'client_sha256': client['artifact']['sha256']})
        yield 'aio/install', '1-1', ['aio', 'remote-node-1'], rows
    elif 'aio/install' in steps and (not covered or ('remote/add-first' in steps and not expanded)):
        roles = ['aio']
        for key in ('remote/add-first', 'remote/add-second', 'node-management/add-first', 'node-management/add-second'):
            if key in steps:
                roles.extend(role for role in steps[key]['roles'] if role.startswith('remote-node-') and role not in roles)
        yield 'aio/install', None, roles, []
    if 'panel/install' in steps:
        roles = ['panel']
        for key in ('panel/first', 'panel/second', 'panel/third'):
            if key in steps:
                roles.extend(role for role in steps[key]['roles'] if role.startswith('remote-node-'))
        yield 'panel/install', None, roles, []


def enrich(plan: dict, matrix: dict) -> None:
    """Дополнить план до проверки возможностей; ID установки уникален внутри попытки."""
    for cell in plan['cells']:
        installations = []
        combinations = []
        for step, variant, roles, rows in _installations(cell, matrix, not plan['only']):
            install_id = f"{cell['distribution']}/{step}/{variant or 'default'}"
            installations.append({'installation_id': install_id, 'step_id': step,
                                  'combination': variant, 'roles': roles})
            combinations.extend({**row, 'installation_id': install_id} for row in rows)
        cell['installations'] = installations
        cell['required_combinations'] = combinations
        if plan['profile'] == 'release':
            cell['resource_plan'] = [
                {'installation_id': item['installation_id'], 'role': role,
                 'vcpus': 1, 'memory_bytes': 1 << 30, 'root_disk_bytes': 5 << 30,
                 'resize_allowed': False}
                for item in installations for role in item['roles']
            ]
