"""Единая приёмка: выбор истории вместе с необходимыми переходами."""
import argparse
import json
from pathlib import Path
import subprocess
import tarfile

from .acceptance.plan import build_plan
from .acceptance.preparation import freeze, inspect_cell, preparation, write_record
from .podman_e2e import matrix
from .podman_e2e.runtime_distribution import verified_delivery
from .podman_e2e.registry import registry


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--profile', required=True, choices=('development', 'release', 'diagnostic'))
    parser.add_argument('--environment', choices=('podman', 'qemu', 'live-vps'))
    parser.add_argument('--distribution')
    parser.add_argument('--only', help='ID историй или переходов через запятую')
    parser.add_argument('--identity-source', choices=('local', 'github'))
    parser.add_argument('--runtime-archive', type=Path)
    parser.add_argument('--reuse')
    parser.add_argument('--keep-hours', type=float, help='Локально удержать снимок QEMU на указанный срок')
    parser.add_argument('--output-dir', type=Path)
    parser.add_argument('--preparation', type=Path, help='Независимая запись подготовки GitHub')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--plan', action='store_true', help='Только вывести план, не обращаться к целям')
    mode.add_argument('--preflight', action='store_true', help='Осмотреть цели без установки')
    args = parser.parse_args()
    if not args.plan and (not args.identity_source or not args.output_dir):
        parser.error('Для запуска укажите --identity-source и новый --output-dir')
    try:
        plan = build_plan(registry, args)
        from .acceptance.obligations import enrich
        enrich(plan, matrix.load())
        if plan['environment'] == 'qemu':
            from .acceptance.environments.qemu import resource_mode
            plan['resource_mode'] = resource_mode(plan['profile'])
        if args.plan:
            print(json.dumps(plan, ensure_ascii=False))
            return 0
        if args.reuse is not None and not (plan['environment'] == 'qemu' and args.preflight):
            parser.error('Повторное состояние нельзя зачесть как свежий прогон; снимок QEMU доступен с --preflight')
        if plan['identity_source'] == 'github' and not args.runtime_archive:
            parser.error('Для GitHub требуется архив из подготовки')
        with verified_delivery(args.runtime_archive) as (product, archive):
            context = preparation(plan, product, args.preparation)
            cells = freeze(plan, context, args.output_dir)
            from .acceptance.environments import actions
            inspect, _ = actions(plan['environment'], ())
            results = []
            for path, cell in cells:
                inspection_cell = {**cell, 'verified_archive': archive}
                if not args.preflight:
                    inspection_cell.pop('keep_hours', None)
                results.append(inspect_cell(path, inspection_cell, inspect))
            if args.preflight:
                return 0 if all(results) else 1
            from .acceptance.report import publish
            outcomes = []
            for (path, cell), ready in zip(cells, results, strict=True):
                inspection = json.loads((path / 'preflight.json').read_bytes())
                observed = {key: value for key, value in inspection['steps'].items() if value['status'] != 'READY'}
                cleanup = inspection['cleanup']
                if not ready and plan['environment'] == 'qemu':
                    for entry in observed.values():
                        if entry['status'] == 'INCOMPLETE':
                            entry['facts'] = {'phase': 'preflight', 'failure_path': inspection['facts'].get('failure_path', [])}
                keys = [step['step_id'] for step in cell['steps']]
                _, handlers = actions(plan['environment'], tuple(keys))
                resources = ()
                if ready and plan['profile'] == 'diagnostic' and tuple(keys) in handlers:
                    observed, cleanup = handlers[tuple(keys)](path, cell, archive)
                    if cell['environment'] == 'qemu':
                        execution = json.loads((path / 'pair-state.json').read_bytes())
                        resources = execution['facts'].get('resource_observations', ())
                        last = observed.get(keys[-1])
                        if last and last['status'] == 'PASS' and (not resources or keys[-1] in execution['missing']):
                            last.update(status='INCOMPLETE', reason='Не завершён сбор показаний QEMU')
                elif ready and plan['profile'] == 'diagnostic' and len(keys) == 1 and keys[0] in handlers:
                    facts = handlers[keys[0]](path, cell, archive)
                    write_record(path / 'installation.json', facts)
                    observed[keys[0]] = {'status': facts['status'], 'facts': facts}
                    cleanup = facts.get('cleanup', 'INCOMPLETE')
                outcomes.append(publish(path, cell, observed, cleanup=cleanup, resource_observations=resources))
            return 0 if all(status == 'PASS' for status in outcomes) else 1
    except (ValueError, OSError, tarfile.TarError, subprocess.CalledProcessError) as exc:
        parser.error(str(exc))


if __name__ == '__main__':
    raise SystemExit(main())
