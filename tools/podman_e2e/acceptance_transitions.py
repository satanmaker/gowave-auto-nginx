"""Переходы реестра: исходные привязки не являются вторыми исполнителями."""
from __future__ import annotations

from . import groups


BACKUPS = ('MN-BACKUP', 'MN-BACKUP-VOL', 'MN-BACKUP-BAD', 'NEG-11-12', 'MN-RESTORE')
CLEAN = {'aio': 'clean-aio', 'panel': 'clean-panel'}
PROFILES = ['development', 'release', 'diagnostic', 'live-vps']
NODE_MANAGEMENT_CASES = {
    'MTLS-01', 'MTLS-02', 'MTLS-03', 'MTLS-04', 'MTLS-05', 'MTLS-06', 'MTLS-07', 'MTLS-08',
    'MN-SSHKEY', 'MN-DUP-ADD', 'MN-ADD-NODE-REFUSED',
}


def transitions(rows: list[dict]) -> list[dict]:
    steps = {}
    producers = {}

    def add(key, start, end, action, observation, owner, *, profiles=PROFILES, requires=(), roles=(), after=()):
        if key in steps:
            raise ValueError(f'{key}: повторный переход')
        dependencies = list(dict.fromkeys([*producers.get(start, []), *after]))
        steps[key] = {
            'id': key, 'input_state': start, 'output_state': end, 'action': action,
            'observation': observation, 'owner': owner, 'depends_on': dependencies,
            'profiles': profiles, 'capabilities': list(requires), 'roles': list(roles),
            'permissions': (['operator-confirmation', 'verified-host-keys'] if 'public-network' in requires
                            else ['isolated-target'] if start != 'source' else ['read-source']),
        }
        if end != start:
            producers[end] = [key]

    add('aio/install', CLEAN['aio'], 'local', 'install', 'Панель и локальная нода работают', 'installation',
        requires=['fresh-target'], roles=['panel', 'local-node'])
    add('local/traffic', 'local', 'local-proven', 'subscribe-and-transfer', 'Получатель видит локальную ноду',
        'protocols', requires=['distinct-egress'], roles=['client', 'receiver', 'local-node'])
    add('remote/add-first', 'local-proven', 'one-remote', 'node add', 'Регистрация и оба выхода',
        'node-management', requires=['ssh', 'distinct-egress'], roles=['panel', 'remote-node-1', 'client', 'receiver'])
    add('remote/add-second', 'one-remote', 'expanded', 'node add', 'Сохранены старые и добавлен новый выход',
        'node-management', requires=['ssh', 'distinct-egress'], roles=['panel', 'remote-node-2', 'client', 'receiver'])
    add('panel/install', CLEAN['panel'], 'empty-panel', 'install panel-only',
        'Пустая Панель, нет локальной ноды и её трафика', 'installation', requires=['fresh-target'], roles=['panel'])
    add('panel/first', 'empty-panel', 'panel-one', 'node add', 'Первая регистрация и удалённый выход',
        'node-management', requires=['ssh', 'distinct-egress'], roles=['panel', 'remote-node-1', 'client', 'receiver'],
        after=['empty-panel/po-host', 'empty-panel/po-api', 'empty-panel/po-unreachable',
               'empty-panel/mn-add-node-refused'])
    add('panel/second', 'panel-one', 'panel-pair', 'node add', 'Работает вторая удалённая нода',
        'node-management', requires=['ssh'], roles=['panel', 'remote-node-2'])
    add('panel/third', 'panel-pair', 'panel-three', 'node add', 'Три ноды при отдельной Панели',
        'node-management', requires=['four-targets'], roles=['panel', 'remote-node-3'])
    add('node-management/add-first', 'local', 'node-one', 'node add',
        'Локальный выход сохранён, первая удалённая нода добавлена', 'node-management',
        requires=['ssh', 'distinct-egress'],
        roles=['panel', 'local-node', 'remote-node-1', 'client', 'receiver'])
    add('node-management/add-second', 'node-one', 'node-two', 'node add',
        'Прежние выходы сохранены, вторая удалённая нода добавлена', 'node-management',
        requires=['ssh', 'distinct-egress'],
        roles=['panel', 'local-node', 'remote-node-1', 'remote-node-2', 'client', 'receiver'])

    for state in ('local-proven', 'expanded'):
        previous = []
        for case in BACKUPS:
            key = f'{state}/{case}'
            add(key, state, state, case, 'Исход операции и сохранность доступа', 'recovery',
                requires=['backup-v1'], after=previous, roles=['panel', 'local-node'] +
                (['remote-node-1', 'remote-node-2'] if state == 'expanded' else []))
            previous = [key]
    steps['remote/add-first']['depends_on'].append('local-proven/MN-RESTORE')

    entries = {
        'AIO-INSTALL-WIZARD': ('aio', ['local-node']),
        'PO-INSTALL-WIZARD': ('panel', ['remote-node-1']),
        'MN-PARTIAL-SUCCESS': ('panel', ['remote-node-1', 'remote-node-2']),
        'MN-WIZARD-FLOW': ('aio', ['local-node', 'remote-node-1', 'remote-node-2']),
        'MN-ENV-CONTRACT': ('aio', ['local-node', 'remote-node-1']),
        'PO-CASCADE-AUTO': ('panel', ['remote-node-1', 'remote-node-2', 'remote-node-3']),
        'PO-CASCADE-SHARED': ('panel', ['remote-node-1', 'remote-node-2', 'remote-node-3']),
    }
    previous_disk_step = []
    disk = 'guest-disk'
    assignments = {}
    for row in rows:
        env = row['conditions']['environment']
        topology = row.get('topology')
        journey = row['journey_id']
        profiles = PROFILES
        requires = ['product-cli']
        if env == 'static':
            state, requires, profiles = 'source', ['repository'], ['static']
        elif env == 'qemu':
            state = disk
            requires, profiles = ['cold-boot', 'persistent-disk'], ['release', 'diagnostic']
        elif env in ('live-vps', 'live-only'):
            state, requires, profiles = 'public-targets', ['public-network'], ['live-vps']
        elif topology == 'aio':
            state = 'local-proven'
        elif topology == 'multi-node':
            state = 'node-two' if journey in NODE_MANAGEMENT_CASES else 'expanded'
            if journey in ('SUB-SERVED', 'SUB-B64'):
                state = 'node-one'
        elif journey.startswith('PO-CASCADE'):
            state = ('panel-three' if 'FANOUT' in journey or 'SHARED' in journey
                     or journey in ('PO-CASCADE-DIRECT', 'PO-CASCADE-AUTO') else 'panel-pair')
        elif journey.startswith('PO-SQUAD'):
            state = 'panel-one'
        else:
            state = 'empty-panel'
        key = f"{state}/{row['step_id']}"
        if journey in BACKUPS and topology == 'multi-node':
            key = f'expanded/{journey}'
        elif topology and env != 'live-only':
            key = {'AIO-INSTALL': 'aio/install', 'PO-INSTALL': 'panel/install',
                   'MN-INSTALL': 'aio/install', 'NODE-04': 'remote/add-first'}.get(journey, key)
        if journey in entries and topology:
            base, servers = entries[journey]
            key = f"installation/{row['step_id']}"
            if key not in steps:
                add(key, CLEAN[base], f'{key}/observed', row['input'], row['observation'], 'installation',
                    requires=['fresh-target', 'product-cli', 'ssh'], roles=['operator', 'panel', *servers])
        if journey == 'MN-INSTALL':
            row['transfer'] = 'reference'
        if row['transfer'] != 'reference':
            owner, source = assignments.setdefault(key, (row['owner'], row['source']))
            if owner != row['owner']:
                raise ValueError(f"{key}: второй владелец: {source} и {row['source']}")
        if key not in steps:
            after = [f'{state}/{dep}' for dep in row.get('depends_on', [])]
            if key in ('local-proven/sub-b64', 'node-one/sub-b64'):
                after.append(f'{state}/sub-served')
            if key == 'local-proven/sub-edge-bad':
                after.append('local-proven/sub-edge')
            if key in ('empty-panel/po-unreachable', 'empty-panel/mn-add-node-refused'):
                after.extend(['empty-panel/po-host', 'empty-panel/po-api'])
            end = state
            if env == 'qemu':
                after.extend(previous_disk_step)
                previous_disk_step = [key]
                disk = end = {'cold-boot-restore-node': 'node-restored',
                              'cold-boot-restore-panel': 'restored-disk'}.get(row['step_id'], state)
                if row['step_id'] == 'cold-boot-preserved':
                    after.extend(['guest-disk/cold-boot-installed-complete', 'restored-disk/cold-boot-restored-complete'])
            add(key, state, end, row['input'], row['observation'], row['owner'],
                profiles=profiles, requires=requires, roles=row['roles'], after=after)
        row['transition'] = key
        row['legacy_owner'] = row['owner']
        row['owner'] = steps[key]['owner']
        if topology and journey in groups.GROUP_CASES[groups.RECOVERY].get(topology, ()):
            row['recovery'] = topology
            before_expansion = steps['remote/add-first']['depends_on']
            if topology == 'aio' and key not in before_expansion:
                before_expansion.append(key)
    for action, observation in (
            ('outage', 'При остановке первой ноды остальные выходы работают до и после её запуска'),
            ('remove-and-return', 'После удаления и возврата ноды сохранены прежние выходы и нет дублей')):
        add('node-two/' + action, 'node-two', 'node-two', action, observation, 'node-management',
            requires=['ssh', 'distinct-egress'],
            roles=['panel', 'local-node', 'remote-node-1', 'remote-node-2', 'client', 'receiver'])
    steps['node-two/outage']['diagnostic_journey'] = 'MN-OUTAGE'
    add('node-one/mn-revoke', 'node-one', 'node-one', 'revoke', 'Отзыв прежнего доступа через обе ноды',
        'subscriptions', requires=['ssh', 'distinct-egress'],
        roles=['panel', 'local-node', 'remote-node-1', 'client', 'receiver'])
    steps['node-one/mn-revoke']['diagnostic_journey'] = 'MN-REVOKE'
    from .matrix import load
    topologies = load()['topologies']
    variants = [*map(str, topologies['aio']['protocol_packs']), *topologies['multi-node']['protocol_pack_pairs']]
    for variant in variants:
        roles = ['operator', 'panel', 'local-node', 'client', 'receiver']
        if '-' in variant:
            roles.append('remote-node-1')
        add('protocols/' + variant, CLEAN['aio'], 'protocols-' + variant, 'install',
            'Передача через наборы ' + variant, 'protocols', profiles=['diagnostic', 'development', 'release'],
            requires=['fresh-target', 'product-cli', 'ssh', 'distinct-egress'], roles=roles)
    for pack in (2, 3, 4):
        add(f'subscriptions/pack-{pack}', CLEAN['aio'], f'subscriptions-{pack}', 'install',
            f'Подписки двух пользователей для набора {pack}', 'subscriptions', profiles=['diagnostic'],
            requires=['fresh-target', 'product-cli', 'distinct-egress'],
            roles=['operator', 'panel', 'local-node', 'client', 'receiver'])
    # Only real data dependencies inside a reused Panel state; destructive Wizard
    # histories (AUTO, SHARED) are separate clean installations above.
    for key, prerequisite in (
            ('panel-pair/po-cascade-upgrade', 'panel-pair/po-cascade-pair'),
            ('panel-pair/po-cascade-pair-neg', 'panel-pair/po-cascade-upgrade'),
            ('panel-three/po-cascade-fanout-neg', 'panel-three/po-cascade-fanout')):
        if key in steps and prerequisite in steps and prerequisite not in steps[key]['depends_on']:
            steps[key]['depends_on'].append(prerequisite)
    # These cases mutate one shared Panel state but do not need each other as
    # prerequisites when run alone; order only those selected together.
    panel_shared_cases = (
        'panel-three/po-cascade-fanout',
        'panel-three/po-cascade-fanout-neg',
        'panel-three/po-cascade-direct',
        'panel-pair/po-cascade-pair',
        'panel-pair/po-cascade-upgrade',
        'panel-pair/po-cascade-pair-neg',
    )
    for index, key in enumerate(panel_shared_cases):
        if key in steps:
            steps[key]['ordered_successors'] = list(panel_shared_cases[index + 1:])
    add('pilot/register', 'local', 'pilot-pair', 'node add', 'Доступ и регистрация пары на чистой установке',
        'node-management', profiles=['diagnostic'], requires=['ssh'], roles=['panel', 'remote-node-1'])
    add('pilot/remote-exit', 'pilot-pair', 'pilot-observed', 'subscribe-and-transfer',
        'Удалённый выход Xray REALITY и независимая запись получателя', 'protocols', profiles=['diagnostic'],
        requires=['distinct-egress'], roles=['panel', 'remote-node-1', 'client', 'receiver'])
    return list(steps.values())
