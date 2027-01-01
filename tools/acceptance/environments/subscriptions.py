"""Чтение выдачи до и после изменения шаблонов на установленной Панели."""
import json


def compatibility(product, facts):
    host = product.require_installed()
    facts['phase'] = 'parser'
    host.operator.run('python3 -c "import yaml" || DEBIAN_FRONTEND=noninteractive '
                      'apt-get install -y --no-install-recommends python3-yaml </dev/null',
                      timeout=300).check_returncode()
    facts['phase'] = 'preset'
    result = product.host_script('python3 /repo/tools/podman_e2e/template_compat.py', timeout=900)
    facts['exit'] = result.returncode
    if result.returncode:
        facts['markers'] = [word for word in ('HTTPError', 'URLError', 'TimeoutError', 'ModuleNotFoundError',
                                               'GoWaveAPIError', 'ValueError', 'KeyError', 'SSLError')
                            if word in result.stderr]
        raise RuntimeError('Не получен отчёт смены шаблонов')
    report = json.loads(result.stdout)
    for key in ('baseline', 'applied', 'after_restore', 'classification', 'share_links', 'restored'):
        facts[key] = report[key]
    for family in ('xray-json', 'mihomo', 'singbox', 'stash'):
        if report['classification'][family] != 'ok' or not report['applied'][family]['has_exit']:
            raise AssertionError('Не подтверждён выход через прокси')
        restored = report['after_restore'][family]
        if restored['status'] != 200 or not restored['identical_to_baseline']:
            raise AssertionError('Содержимое после восстановления изменилось')
    touched = {row['template_type'] for row in report['applied_rows']}
    if len(touched) != 4 or not touched.issubset(report['restored']):
        raise AssertionError('Не восстановлены все изменённые шаблоны')
    links = report['share_links']
    if not report['all_families_changed']:
        raise AssertionError('Шаблон не изменил выдачу одного из семейств')
    if (not links['baseline_bytes'] or not links['identical'] or not links['identical_after_restore']
            or any(links[phase + '_status'] != 200 for phase in ('baseline', 'applied', 'restored'))):
        raise AssertionError('Смена шаблона изменила ссылки')
    facts['phase'] = 'restored'
