import hashlib
import json
import os
import sys
from pathlib import Path


sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core.events import Event
from core.state import session


MANIFEST_SHA = '46ff61262d121e97a62468dc6dd4e8309c0d388548d349ba4269da6357d6f4a2'
GUIDE = 'skills/using-superpowers/SKILL.md'


def context(event):
    root = Path(__file__).resolve().parents[3]
    name = event['hook_event_name']
    if not event['session_id'] or Path(os.environ.get('QWEN_PROJECT_DIR') or event['cwd']).resolve() != root:
        raise ValueError
    if name == 'SubagentStart':
        if not event['agent_id'] or not event['agent_type']:
            raise ValueError
    elif name == 'PostToolUse':
        if event['tool_name'] != 'run_shell_command' or not isinstance(event['tool_input'], dict):
            raise ValueError
        if event['tool_input'].get('is_background') is not True:
            return {}
    elif name != 'SessionStart' or event['source'] not in ('startup', 'resume', 'clear', 'compact'):
        raise ValueError
    agents = root / '.agents'
    manifest = agents / 'superpowers-manifest.json'
    if manifest.is_symlink() or agents.is_symlink():
        raise ValueError
    raw = manifest.read_bytes()
    if hashlib.sha256(raw).hexdigest() != MANIFEST_SHA:
        raise ValueError
    entries = json.loads(raw)['files']
    for relative, entry in entries.items():
        path = agents / relative
        if path.resolve(strict=True) != path or not path.is_file():
            raise ValueError
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != entry['target_sha256']:
            raise ValueError
        if relative == GUIDE:
            guide = data.decode('utf-8')
        elif relative == 'skills/systematic-debugging/SKILL.md':
            debugging = data.decode('utf-8')
    if name == 'PostToolUse' or (name == 'SessionStart' and event['source'] == 'compact'):
        owner = Event(kind='start', root=root, directory=root, client='qwen', session=event['session_id'])
        with session(owner) as state:
            if name == 'SessionStart':
                state.pop('debugDelivery', None)
            else:
                agent = event.get('agent_id') or ''
                key = hashlib.sha256(agent.encode()).hexdigest()
                sent = state.setdefault('debugDelivery', {})
                guide = ('Launch is not completion. Wait for the notification. If it reports failure, '
                         'apply systematic-debugging before responding. Distinguish observed exit '
                         'from unobserved intermediate results. Do not retry or propose a change '
                         'without evidence. If the procedure is no longer visible, load it first.')
                if sent.get(key) != MANIFEST_SHA:
                    guide += '\n\n' + debugging
                    sent[key] = MANIFEST_SHA
    elif name == 'SubagentStart':
        guide = guide.split('<SUBAGENT-STOP>', 1)[1].split('</SUBAGENT-STOP>', 1)[0].strip()
    return {'hookSpecificOutput': {'hookEventName': name, 'additionalContext': guide}}


if __name__ == '__main__':
    try:
        print(json.dumps(context(json.load(sys.stdin)), ensure_ascii=False))
    except (OSError, RuntimeError, ValueError, TypeError, KeyError):
        sys.exit('Доставка правил не подтверждена: проверьте событие и поставку проекта.')
