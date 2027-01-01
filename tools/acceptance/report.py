"""Первичный результат и представление JUnit, не свидетельство допуска."""
from datetime import datetime, timezone
from hashlib import sha256
from xml.etree import ElementTree as ET

from .preparation import write_record, write_text


def junit(report):
    rows = list(report['steps'])
    if report.get('cleanup') not in (None, 'PASS'):
        rows.append({'step_id': 'cleanup', 'journey_id': 'execution', 'status': report['cleanup']})
    if report.get('status') not in (None, 'PASS') and not any(
            row['status'] == report['status'] for row in rows):
        rows.append({'step_id': 'overall', 'journey_id': 'execution', 'status': report['status']})
    root = ET.Element('testsuite', name=report['profile'], tests=str(len(rows)))
    counts = {'failures': 0, 'errors': 0, 'skipped': 0}
    for step in rows:
        test = ET.SubElement(root, 'testcase', name=step['step_id'], classname=step['journey_id'])
        status = step['status']
        if status == 'PASS':
            continue
        if status == 'FAIL':
            tag, field = 'failure', 'failures'
        elif status in ('BLOCKED', 'NOT_RUN'):
            tag, field = 'skipped', 'skipped'
        else:
            tag, field = 'error', 'errors'
        counts[field] += 1
        ET.SubElement(test, tag, type=status, message=step.get('reason') or status)
    root.attrib.update({key: str(value) for key, value in counts.items()})
    return ET.tostring(root, encoding='unicode')


def publish(path, cell, observed, *, cleanup, resource_observations=()):
    results = []
    for step in cell['steps']:
        key = step['step_id']
        record = observed.get(key, {'status': 'NOT_RUN', 'reason': 'Нет наблюдения'})
        journey = next((name for name in step['journey_ids'] if name in cell['only']), step['journey_ids'][0])
        combinations = []
        for required in cell['required_combinations']:
            if required['step_id'] != key:
                continue
            measured = [item for item in record.get('measurements', []) if required.items() <= item.items()]
            status = measured[0]['status'] if len(measured) == 1 else 'NOT_RUN'
            if len(measured) > 1:
                status = 'FAIL' if any(m['status'] == 'FAIL' for m in measured) else 'INCOMPLETE'
            combination = {**required, 'status': status, 'measurement_count': len(measured)}
            if key.startswith('protocols/') and len(measured) == 1:
                combination['request_id'] = measured[0]['request_id']
            combinations.append(combination)
        if any(item['status'] == 'FAIL' for item in combinations):
            record = {**record, 'status': 'FAIL'}
        elif record['status'] == 'PASS' and any(item['status'] != 'PASS' for item in combinations):
            record = {**record, 'status': 'INCOMPLETE', 'reason': 'Нет подтверждения всех сочетаний'}
        results.append({'step_id': key, 'journey_id': journey, 'input_state': step['input_state'],
                        'output_state': step['output_state'], 'status': record['status'],
                        'reason': record.get('reason', ''), 'facts': record.get('facts', {}),
                        'combinations': combinations})
    statuses = {row['status'] for row in results}
    resources = list(resource_observations)
    if 'FAIL' in statuses:
        overall = 'FAIL'
    elif cleanup == 'TEARDOWN_FAILED':
        overall = cleanup
    elif statuses != {'PASS'} or cleanup != 'PASS' or (cell.get('resource_plan') and not resources):
        overall = 'INCOMPLETE'
    else:
        overall = 'PASS'
    metadata = {k: cell[k] for k in ('profile', 'environment', 'distribution', 'identity_source',
                                     'selection_mode', 'state_origin', 'only', 'source_commit', 'source_tree',
                                     'harness_commit', 'harness_tree', 'delivery', 'inputs', 'campaign_id',
                                     'ci_run_id', 'ci_run_attempt', 'run_id')}
    report = {**metadata, 'schema': 'acceptance-result/v1', 'status': overall, 'steps': results,
              'expected_sha256': sha256((path / 'expected-execution.json').read_bytes()).hexdigest(),
              'recorded_at': datetime.now(timezone.utc).isoformat(), 'cleanup': cleanup,
              'resource_observations': resources, 'not_applicable': cell['not_applicable']}
    write_record(path / 'result.json', report)
    write_text(path / 'junit.xml', junit(report))
    return overall
