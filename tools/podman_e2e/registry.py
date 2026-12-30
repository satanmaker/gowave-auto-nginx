"""Ведомость переноса обещаний приёмки. Не запускает стенды."""
from __future__ import annotations

import argparse
import json
from collections import Counter

from . import catalog, catalog_observations, external_observations, matrix, result_v2, target_image
from .acceptance_transitions import transitions
from .registry_audit import audit, identities
from . import trace


def aio_plans(document: dict, rows: list[dict]) -> dict:
    settings = matrix.load()
    plans = {}
    successors = {row['journey_id'] for row in rows if row.get('topology') == 'aio'
                  and row['id'] == row['journey_id'] and row['step_id'] and row['owner']}
    for distro in sorted(target_image.DISTRIBUTIONS):
        plans[distro] = {}
        for pack in settings['topologies']['aio']['protocol_packs']:
            options = {'distribution': distro, 'protocol_pack': pack}
            parts = {}
            for mode in ('full', 'access', 'lifecycle'):
                try:
                    journeys = result_v2.catalog_journeys('aio', options, document, settings, selection_mode=mode)
                except ValueError as error:
                    raise ValueError(f'{distro} AIO {pack} {mode}: {error}') from error
                parts[mode] = [item['id'] for item in journeys]
            full, access, lifecycle = (set(parts[key]) for key in ('full', 'access', 'lifecycle'))
            bad = ((access ^ result_v2.AIO_ACCESS_IDS) | (lifecycle ^ (full - result_v2.AIO_ACCESS_IDS))
                   | (access & lifecycle) | (full - successors))
            if bad:
                raise ValueError(f'{distro} AIO {pack}: нарушено разделение или нет преемника: {sorted(bad)}')
            plans[distro][pack] = parts
    return plans


def component_scope(root) -> dict:
    backlog = (root / 'docs/BACKLOG.md').read_text(encoding='utf-8').splitlines()
    deferred = {line.split('.')[0][4:]: line.split('**')[1] for line in backlog if line.startswith('- **RC-')}
    if not {f'RC-{index}' for index in range(1, 6)} <= deferred.keys():
        raise ValueError('docs/BACKLOG.md: потеряно отложенное сочетание RC-1…RC-5')
    return {
        'source': 'upgrade-runtime-components-for-release',
        'required': {
            'installation': ['NGX-PIN', 'закрепление пакетов и отказ понижения'],
            'subscriptions': ['SUB-SERVED', 'SUB-B64', '/json', '/v2ray-json', '/json-old', 'Mihomo YAML',
                              'Host Mapper, сохранение прав и отзыв'],
            'protocols': ['Xray 26.11.9 и 26.12.22', 'VLESS и Trojan', 'none и split-ru',
                          'AIO-DP-TROJAN-GRPC-xray: 16 МиБ в обоих направлениях', 'Mihomo 1.19.36'],
            'cascades': ['два поколения ядра, прямые и каскадные передачи'],
            'routing': ['XFF', 'серверный DNS', 'смена геоданных и сохранение пары при отказе'],
            'lifecycle': ['nginx update', 'xray update', 'смена процесса, отказ, журнал и откат'],
        },
        'deferred_not_credited': deferred,
    }


def registry() -> dict:
    root = catalog.REPO_ROOT
    document = catalog.load_catalog()
    table, errors = trace.audited()
    errors.extend(catalog.validate_catalog(document) + catalog.parity_audit(document))
    errors.extend(f"traceability.yaml: {row['scenario']}: нет привязки"
                  for section in table['requirements'] for row in section['scenarios']
                  if not row.get('journeys') and not row.get('audits'))
    if errors:
        raise ValueError('\n'.join(errors))
    rows = catalog_observations.observations(root)
    expected = {case['id'] for case in document['cases']}
    actual = {row['id'] for row in rows if 'topology' in row}
    if expected != actual:
        raise ValueError(f'catalog.yaml: расходятся привязки {sorted(expected ^ actual)}')
    rows.extend(external_observations.observations(root))
    bindings = identities(rows)
    steps = transitions(rows)
    audit(root, bindings, rows, steps)
    return {'catalog': document['counts'], 'observations': rows, 'transitions': steps,
            'aio': aio_plans(document, rows), 'components': component_scope(root),
            'sources': dict(Counter(row['conditions']['environment'] for row in rows))}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('show', 'check'))
    args = parser.parse_args()
    try:
        data = registry()
    except (OSError, ValueError) as error:
        parser.error(str(error))
    if args.command == 'check':
        del data['observations']
    print(json.dumps(data, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
