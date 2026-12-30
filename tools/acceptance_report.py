"""Прочитать прежний отчёт без запуска стенда или выдачи допуска."""
import argparse
import json
from pathlib import Path

from .acceptance.preparation import write_record


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--environment', choices=('qemu', 'live-vps'))
    mode.add_argument('--require-profile', choices=('development', 'release'),
                      help='Сверить только профиль первичного результата, без выдачи допуска')
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path)
    args = parser.parse_args()
    if args.require_profile:
        from .verify_distribution import parse_json
        if args.output_dir:
            parser.error('Сверка профиля не создаёт файлов')
        try:
            record = parse_json(args.source.read_bytes())
        except (ValueError, OSError) as exc:
            parser.error(str(exc))
        if (not isinstance(record, dict) or record.get('schema') != 'acceptance-result/v1'
                or record.get('profile') != args.require_profile or record.get('selection_mode') != 'full'
                or record.get('state_origin') != 'fresh' or record.get('only') != []):
            parser.error('Требуется полный профиль с чистым состоянием: diagnostic и selected неприменимы')
        if record.get('status') != 'PASS':
            parser.error('Профиль совпадает, но ячейка не пройдена')
        print('Совпадение профиля не является допуском')
        return 0
    if not args.output_dir:
        parser.error('Для преобразования требуется --output-dir')
    if args.environment == 'qemu':
        from .acceptance.adapters.qemu_report import convert
    else:
        from .acceptance.adapters.vps_report import convert
    try:
        result = convert(args.source, args.output_dir)
        report = {**result, 'schema': 'acceptance-import/v1', 'environment': args.environment,
                  'profile': 'diagnostic', 'selection_mode': 'selected'}
        write_record(args.output_dir / 'import.json', report)
    except (ValueError, OSError) as error:
        parser.error(str(error))
    print(json.dumps({'status': report['status'], 'steps': len(report['steps'])}))
    return {'PASS': 0, 'INCOMPLETE': 2}.get(report['status'], 1)


if __name__ == '__main__':
    raise SystemExit(main())
