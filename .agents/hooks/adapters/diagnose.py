import hashlib
import json
import os
import signal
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
    agents = root / '.agents'
    manifest_path = agents / 'superpowers-manifest.json'
    if manifest_path.resolve(strict=True) != manifest_path or not manifest_path.is_file():
        raise ValueError
    manifest = json.loads(manifest_path.read_bytes())
    sources = {path: entry['source_sha256'] for path, entry in manifest['files'].items()
               if path.startswith('skills/diagnosing-superpowers/')}
    # Закрепляем весь набор путей и исходных сумм независимо от прочих адаптаций.
    if hashlib.sha256(json.dumps(sources, sort_keys=True).encode()).hexdigest() != (
            'e4201c21429e45823ddcbf4598f7da576cabf0b4e89be043f7502d5a673f9316'):
        raise ValueError
    settings = json.loads((Path.home() / '.qwen/settings.json').read_bytes())
    model = os.environ.get('QWEN_DIAGNOSTIC_MODEL', settings['model']['name'])
    route = next(m for m in settings['modelProviders']['openai'] if m['id'] == model)
    provider = {k: route[k] for k in ('id', 'baseUrl', 'envKey', 'capabilities') if k in route}
    env = {'PATH': '/usr/bin', 'HOME': '/session', 'LANG': 'C.UTF-8'}
    key = provider['envKey']
    if key not in {'OPENAI_API_KEY', 'CLI_PROXY_API_KEY'}:
        raise ValueError
    env[key] = os.environ[key]
    launched = False
    try:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            work = base / 'work'
            home = base / 'session'
            config = home / '.qwen'
            config.mkdir(parents=True)
            for path, digest in sources.items():
                source = agents / path
                if source.resolve(strict=True) != source or not source.is_file():
                    raise ValueError
                content = source.read_bytes()
                if hashlib.sha256(content).hexdigest() != digest:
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
            launched = True
            run_client(work, home, provider, prompt, env)
    except Exception:
        if launched:
            sys.exit('Ошибка запуска или ответа клиента: передача разрешённой проекции модели возможна.')
        raise


def run_client(work, home, provider, prompt, env):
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


def interrupt(signum, frame):
    signal.pthread_sigmask(signal.SIG_BLOCK, INTERRUPTS)
    raise SystemExit(128 + signum)


if __name__ == '__main__':
    INTERRUPTS = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)
    for signum in INTERRUPTS:
        signal.signal(signum, interrupt)
    try:
        main()
    except (ValueError, KeyError, TypeError, AttributeError, StopIteration, OSError, subprocess.SubprocessError):
        sys.exit('Разбор запрещён до Locate: требуется согласованная обезличенная копия и изоляция.')
