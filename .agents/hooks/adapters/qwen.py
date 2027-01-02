import json
import os
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core import Decision, Event, dispatch


def translate(data):
    name = data['hook_event_name']
    tool = data.get('tool_name')
    args = data.get('tool_input', {})
    base = dict(version=1, root=os.environ.get('QWEN_PROJECT_DIR') or data['cwd'],
                directory=data['cwd'], client='qwen', session=data['session_id'])
    if name == 'SessionStart':
        base.update(kind='start', resume=data.get('source') in ('resume', 'compact'))
    elif name == 'PreToolUse' and tool == 'run_shell_command':
        base.update(kind='before_command', command=args['command'], can_confirm=True,
                    directory=args.get('directory') or data['cwd'])
    elif name == 'PostToolUse' and tool in ('edit', 'write_file'):
        base.update(kind='after_write', path=args['file_path'],
                    replacement=args.get('new_string') if tool == 'edit' else None)
    elif name == 'Stop':
        active = any(task['status'] in ('running', 'pending', 'paused') for task in data.get('background_tasks', []))
        base.update(kind='before_finish', retry=data.get('stop_hook_active', False), busy=active)
    elif name == 'PreToolUse':
        raise ValueError('Неизвестный инструмент')
    else:
        return None
    return Event.from_dict(base)


def response(name: str, decision: Decision):
    if decision.action == 'pass':
        return {}
    if not decision.reason.strip():
        raise ValueError('Отсутствует объяснение')
    if name == 'PreToolUse' and decision.action in ('deny', 'confirm'):
        return {'hookSpecificOutput': {'hookEventName': name,
                                       'permissionDecision': 'ask' if decision.action == 'confirm' else 'deny',
                                       'permissionDecisionReason': decision.reason}}
    if name in ('SessionStart', 'PostToolUse') and decision.action == 'notify':
        return {'hookSpecificOutput': {'hookEventName': name, 'additionalContext': decision.reason}}
    if name == 'Stop' and decision.action == 'hold':
        return {'decision': 'block', 'reason': decision.reason}
    raise ValueError('Неподдерживаемое решение')


if __name__ == '__main__':
    try:
        payload = json.load(sys.stdin)
        event = translate(payload)
        reply = response(payload['hook_event_name'], dispatch(event)) if event else {}
        print(json.dumps(reply, ensure_ascii=False))
    except Exception:
        print('Не удалось обработать событие проекта', file=sys.stderr)
        sys.exit(2)
