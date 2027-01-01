import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


KINDS = {'system', 'stream_event', 'assistant', 'user', 'result'}
BLOCKS = {'tool_use', 'tool_result', 'text', 'thinking'}


def project(stream):
    calls = {}
    for number, line in enumerate(stream, 1):
        event = json.loads(line)
        kind = event['type']
        if kind not in KINDS:
            raise ValueError
        blocks = []
        for block in event.get('message', {}).get('content', []):
            tag = block['type']
            if tag not in BLOCKS:
                raise ValueError
            if tag == 'tool_use':
                if kind != 'assistant' or block['id'] in calls:
                    raise ValueError
                calls[block['id']] = f'{number}.{len(blocks) + 1}'
                tag = 'skill' if block['name'] == 'skill' else 'other_tool'
            elif tag == 'tool_result':
                if kind != 'user' or type(block.get('is_error')) is not bool:
                    raise ValueError
                tag = ('error:' if block['is_error'] else 'ok:') + calls.pop(block['tool_use_id'])
            blocks.append(tag)
        yield f'{number} {kind} {" ".join(blocks)}'.rstrip() + '\n'


def main():
    if sys.argv[1:] == ['--project']:
        data = ''.join(project(sys.stdin.buffer))
        if not data:
            raise ValueError
        sys.stdout.write(data)
        return
    if len(sys.argv) != 3 or sys.argv[1] != '--approved-sha256':
        raise ValueError
    data = sys.stdin.buffer.read()
    if not data or hashlib.sha256(data).hexdigest() != sys.argv[2]:
        raise ValueError
    pending = set()
    for number, line in enumerate(data.decode('ascii').split('\n')[:-1], 1):
        index, kind, *blocks = line.split(' ')
        if index != str(number) or kind not in KINDS:
            raise ValueError
        for offset, block in enumerate(blocks, 1):
            if block in {'skill', 'other_tool'} and kind == 'assistant':
                pending.add(f'{number}.{offset}')
            elif block not in {'text', 'thinking'}:
                status, position = block.split(':')
                if kind != 'user' or status not in {'ok', 'error'}:
                    raise ValueError
                pending.remove(position)
    if not data.endswith(b'\n') or os.isatty(sys.stdin.fileno()):
        raise ValueError
    root = Path(__file__).resolve().parents[3]
    manifest = json.loads((root / '.agents/superpowers-manifest.json').read_bytes())
    settings = json.loads((Path.home() / '.qwen/settings.json').read_bytes())
    model = os.environ.get('QWEN_DIAGNOSTIC_MODEL', settings['model']['name'])
    route = next(m for m in settings['modelProviders']['openai'] if m['id'] == model)
    provider = {k: route[k] for k in ('id', 'baseUrl', 'envKey', 'capabilities') if k in route}
    env = {'PATH': '/usr/bin', 'HOME': '/session', 'LANG': 'C.UTF-8'}
    key = provider['envKey']
    if key not in {'OPENAI_API_KEY', 'CLI_PROXY_API_KEY'}:
        raise ValueError
    env[key] = os.environ[key]
    with tempfile.TemporaryDirectory() as directory:
        base = Path(directory)
        work = base / 'work'
        home = base / 'session'
        config = home / '.qwen'
        config.mkdir(parents=True)
        for path, entry in manifest['files'].items():
            if not path.startswith('skills/diagnosing-superpowers/'):
                continue
            if '..' in Path(path).parts:
                raise ValueError
            content = (root / '.agents' / path).read_bytes()
            if hashlib.sha256(content).hexdigest() != entry['source_sha256']:
                raise ValueError
            target = work / '.agents' / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
        (work / 'events.txt').write_bytes(data)
        (config / 'settings.json').write_text(json.dumps({
            'modelProviders': {'openai': [provider]}, 'model': {'name': provider['id']},
            'security': {'auth': {'selectedType': 'openai'}},
            'tools': {'core': ['skill', 'read_file'], 'disabled': ['agent', 'workflow', 'web_fetch']},
        }))
        prompt = ('Загрузи diagnosing-superpowers. Только разбор событий /work/events.txt: '
                  'назови позиции запроса навыка и ответа, ошибки и границы доказательства. '
                  'Формат: строка, роль, блоки; ok:N.K означает успех блока K строки N. '
                  'Других источников нет. Не ищи оригиналы, не делегируй, не публикуй.')
        result = subprocess.run([
            '/usr/bin/bwrap', '--unshare-all', '--share-net', '--die-with-parent', '--new-session',
            '--ro-bind', '/usr', '/usr', '--symlink', 'usr/lib', '/lib64', '--symlink', 'usr/lib', '/lib',
            '--symlink', 'usr/bin', '/bin', '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp',
            '--ro-bind', str(work), '/work', '--bind', str(home), '/session', '--chdir', '/work',
            'qwen', '--approval-mode', 'default', '-m', provider['id'], '-p', prompt, '-o', 'stream-json',
        ], env=env, stdin=subprocess.DEVNULL, capture_output=True, check=True)
        for line in result.stdout.splitlines():
            event = json.loads(line)
            if event['type'] == 'assistant':
                for block in event['message']['content']:
                    if block['type'] == 'tool_use':
                        print(block['name'])
            elif event['type'] == 'result' and event['subtype'] == 'success':
                print(event['result'])
                return
        raise ValueError


if __name__ == '__main__':
    try:
        main()
    except (ValueError, KeyError, TypeError, AttributeError, StopIteration, OSError, subprocess.SubprocessError):
        sys.exit('Разбор запрещён до Locate: требуется согласованная обезличенная копия и изоляция.')
