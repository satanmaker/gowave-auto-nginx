"""Диагностика старого отчёта QEMU, не свидетельство прохождения release."""
import argparse
import json
import os
from pathlib import Path
import re
import tempfile

from tools.podman_e2e.panel_surface import REPRESENTATIONS
from tools.verify_distribution import DISTRIBUTIONS, parse_json, sha256


_PHASES = {'installed': 'guest-disk', 'restored': 'restored-disk'}
_PAYLOADS = {f'{name}.payload' for name, _, _ in REPRESENTATIONS}


def _step(step_id, passed, reason):
    return {'step_id': step_id, 'status': 'PASS' if passed else 'FAIL',
            'reason': '' if passed else reason}


def _complete(digests):
    return (isinstance(digests, dict) and digests.keys() == _PAYLOADS
            and all(isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value)
                    for value in digests.values()))


def _cold_boot(record):
    # Только наблюдения, вошедшие в итоговый JSON, без догадок о других шагах.
    boots = [record.get('install_boot_id')]
    for phase, disk in _PHASES.items():
        prefix = f'{disk}/cold-boot-{phase}-'
        boots.append(record.get('cold_boot_id' if phase == 'installed' else 'restored_boot_id'))
        distinct = (all(isinstance(value, str) and value.strip() for value in boots)
                    and len(set(boots)) == len(boots))
        if phase == 'restored':
            distinct = distinct and record.get('all_boot_ids_distinct') is True
        yield _step(prefix + 'boot-id', distinct, 'Не подтверждена новая загрузка')
        login = record.get(f'{phase}_login_status')
        yield _step(prefix + 'login', type(login) is int and login == 200, 'Нет HTTP 200 при входе')
        complete = (_complete(record.get(f'{phase}_subscription_digests'))
                    and record.get(f'{phase}_subscriptions_ok') is True)
        yield _step(prefix + 'complete', complete, 'Не подтверждены все представления подписки')
        traffic = record.get(f'{phase}_traffic')
        if not isinstance(traffic, dict):
            traffic = {}
        profiles = traffic.get('profile_count')
        delivered = traffic.get('delivered_count')
        missing = traffic.get('missing_request_ids')
        sent = (type(profiles) is int and profiles > 0 and type(delivered) is int
                and delivered == profiles and traffic.get('selected_network') == 'hysteria')
        yield _step(prefix + 'delivery', sent, 'Не подтверждена передача по всем профилям')
        yield _step(prefix + 'receipt', type(missing) is int and missing == 0 and sent,
                    'Не подтверждён приём всех запросов')
    before = record.get('installed_subscription_digests')
    preserved = (record.get('subscription_bytes_preserved') is True and _complete(before)
                 and before == record.get('restored_subscription_digests'))
    yield _step('restored-disk/cold-boot-preserved', preserved,
                'Не подтверждено совпадение подписок после восстановления')


def convert(source: Path, output: Path) -> dict:
    """Сохранить исходные байты для прежнего потребителя, вернуть только открытые поля."""
    if source.is_symlink() or not source.is_file():
        raise ValueError('Требуется обычный файл QEMU')
    raw = source.read_bytes()
    record = parse_json(raw)
    if not isinstance(record, dict) or record.get('distribution') not in DISTRIBUTIONS:
        raise ValueError('Неизвестная ОС в отчёте QEMU')
    system = record['distribution']
    if 'stage' in record:
        # qemu_host_checks.py пишет отдельную диагностику до итоговой сводки.
        phase = {'install': 'installed', 'restored': 'restored'}.get(record.get('phase'))
        if not phase or record.get('network') != 'hysteria':
            raise ValueError('Неизвестная фаза отказа передачи QEMU')
        name = f'qemu-traffic-failure-{system}.json'
        steps = [_step(f'{_PHASES[phase]}/cold-boot-{phase}-delivery', False,
                       'Отказ проверки передачи QEMU')]
    elif 'install_boot_id' in record:
        name = f'qemu-cold-boot-{system}.json'
        steps = list(_cold_boot(record))
    else:
        raise ValueError('Нет наблюдений холодной загрузки QEMU')

    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    with tempfile.NamedTemporaryFile(dir=output, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, output / name)
            fd = os.open(output, os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            temporary.unlink(missing_ok=True)
    return {'environment': 'qemu', 'distribution': system, 'profile': 'diagnostic',
            'release_eligible': False, 'source_sha256': sha256(raw),
            'status': 'FAIL' if any(step['status'] == 'FAIL' for step in steps) else 'PASS',
            'steps': steps}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    try:
        report = convert(args.source, args.output)
    except (OSError, ValueError, TypeError):
        parser.error('Не удалось прочитать или сохранить отчёт QEMU')
    print(json.dumps(report, ensure_ascii=False))
    return 0 if report['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
