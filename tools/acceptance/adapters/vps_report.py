"""Offline projection of live VPS result.json into public steps and JSON/JUnit."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from tools.acceptance.report import junit
from tools.live_vps.redaction import write_redacted_text
from tools.live_vps.reporting import write_summary_txt
from tools.verify_distribution import parse_json


_CLEANUP = 'operator_access_cleanup'
_PHASES = ('ssh_precondition', 'preflight', 'install', 'verify', 'traffic',
           'negative', 'cascade', 'teardown', _CLEANUP)
_STATUSES = ('PASS', 'FAIL', 'ERROR', 'PARTIAL', 'TEARDOWN_FAILED', 'INCOMPLETE', 'NOT_RUN')
_REASONS = ('udp_path_unknown', 'udp_path_blocked', 'udp_path_relayed',
            'udp_path_undetermined', 'capture_missing', 'attribution_missing')


def _step(name: str, record: dict) -> dict:
    # Never copy free-form messages, target names, proxy tags or unknown identifiers.
    status = record.get('status')
    if status == 'BLOCKED':
        status, reason = 'NOT_RUN', 'dependency_blocked'
    elif status in ('SKIP', 'SKIPPED'):
        status, reason = 'NOT_RUN', 'skipped'
    elif status not in _STATUSES:
        status, reason = 'INCOMPLETE', 'missing_or_unknown_status'
    else:
        reason = record.get('unmeasured_reason')
        if reason not in _REASONS:
            reason = '' if status == 'PASS' else status.lower()
    return {'step_id': name, 'status': status, 'reason': reason}


def _revocation(record: dict) -> dict:
    step = _step(_CLEANUP, record)
    targets = record.get('targets')
    if step['status'] == 'PASS' and not (
        isinstance(targets, dict) and targets and all(
            isinstance(item, dict) and item.get('status') == 'PASS'
            and item.get('key_present') is False and item.get('timer_active') is False
            for item in targets.values()
        )
    ):
        step.update(status='INCOMPLETE', reason='unverified_revocation')
    return step


def _cases(phase: str, record: dict):
    # Same case boundaries as test_live_vps.build_test_cases_from_state. The
    # ordinal within each array identifies a case in the digest-bound source.
    if phase == 'traffic':
        mihomo = record.get('mihomo_results', {})
        if not isinstance(mihomo, dict):
            raise ValueError('invalid Mihomo report')
        groups = [('traffic_xray', record.get('xray_results', [])),
                  ('traffic_mihomo', mihomo.get('results', []))]
    elif phase == 'negative':
        groups = [('negative', record.get('scenarios', []))]
    else:
        return
    for group, cases in groups:
        if not isinstance(cases, list):
            raise ValueError('invalid VPS case list')
        for index, case in enumerate(cases, 1):
            if not isinstance(case, dict):
                raise ValueError('invalid VPS case')
            yield _step(f'{group}_{index}', case)


def _junit(report: dict) -> str:
    # The legacy writer treats PARTIAL and NOT_RUN as success. Use standard
    # JUnit elements and keep the precise outcome even for an overall-only error.
    rows = []
    for step in report['steps']:
        name = step['step_id']
        if name in _PHASES:
            group, name = name, 'phase_' + name
        else:
            group = name.rsplit('_', 1)[0].replace('_', '.')
        rows.append({**step, 'step_id': name, 'journey_id': 'live_vps.' + group})
    if report['status'] not in {row['status'] for row in rows}:
        rows.append({**_step('overall', {'status': report['status']}), 'journey_id': 'live_vps'})
    return junit({'profile': 'LiveVPSE2E', 'steps': rows})


def convert(source: Path, output: Path) -> dict:
    """Convert a single saved report; never open run state or contact a host."""
    raw = source.read_bytes()
    data = parse_json(raw)
    if not isinstance(data, dict) or not isinstance(data.get('results'), dict):
        raise ValueError('expected live VPS result.json')
    results = {}
    steps = []
    for phase, record in data['results'].items():
        if phase not in _PHASES or not isinstance(record, dict):
            raise ValueError('invalid or unsupported VPS phase')
        if phase == _CLEANUP:
            continue
        step = _step(phase, record)
        steps.append(step)
        results[phase] = {'status': step['status'], 'message': step['reason']}
        for child in _cases(phase, record):
            steps.append(child)
            item = {'status': child['status'], 'message': child['reason']}
            if child['reason'] in _REASONS:
                item['unmeasured_reason'] = child['reason']
            if phase == 'negative':
                item['id'] = child['step_id'].removeprefix('negative_')
                results[phase].setdefault('scenarios', []).append(item)
            elif child['step_id'].startswith('traffic_xray_'):
                item['tag'] = child['step_id'].removeprefix('traffic_xray_')
                results[phase].setdefault('xray_results', []).append(item)
            else:
                item['proxy'] = child['step_id'].removeprefix('traffic_mihomo_')
                results[phase].setdefault('mihomo_results', {}).setdefault('results', []).append(item)
    cleanup = _revocation(data['results'].get(_CLEANUP, {}))
    steps.append(cleanup)
    results[_CLEANUP] = {'status': cleanup['status'], 'message': cleanup['reason']}
    status = _step('overall', {'status': data.get('overall')})['status']
    if status == 'PASS':
        outcomes = {step['status'] for step in steps}
        if len(steps) == 1 or outcomes != {'PASS'}:
            status = next((s for s in ('TEARDOWN_FAILED', 'FAIL', 'ERROR', 'PARTIAL')
                           if s in outcomes), 'INCOMPLETE')
    if status == 'NOT_RUN':
        status = 'INCOMPLETE'
    report = {'source_sha256': hashlib.sha256(raw).hexdigest(), 'status': status,
              'revocation': cleanup['status'], 'steps': steps}
    output.mkdir(mode=0o700)
    write_redacted_text(output / 'junit.xml', _junit(report))
    write_redacted_text(output / 'result.json', json.dumps(
        {**report, 'overall': status, 'results': results}, indent=2) + '\n')
    write_summary_txt(output, parse_json((output / 'result.json').read_bytes()))
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    outcome = convert(args.source, args.output)['status']
    raise SystemExit({'PASS': 0, 'INCOMPLETE': 2}.get(outcome, 1))
