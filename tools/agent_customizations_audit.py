"""Контракты ядра, адаптера Qwen Code и публичных команд проектных навыков."""

import argparse
import ast
import hashlib
import json
from pathlib import Path
import os
import re
import shutil
import subprocess
import sys
import tempfile
from uuid import uuid4

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.agents' / 'hooks'))
from core import privacy  # noqa: E402

SETTINGS = '.qwen/settings.json'
EVENTS = {
    'SessionStart': (None, 5), 'PreToolUse': ('^run_shell_command$', 10),
    'PostToolUse': ('^(edit|write_file)$', 10), 'Stop': (None, 45),
}
POLICY = {'minDiskFreeGiB': 4, 'warnPodmanFreeGiB': 8, 'minMemAvailableGiB': 2,
          'warnSwapFreeMiB': 512, 'maxPodmanRootRunners': 4}
COPIES = 'bash-change/scripts/payload_copies.py'
SUMMARY = 'podman-triage/scripts/run_summary.py'
COMPACT = {'acceptance-case', 'bash-change', 'podman-run', 'podman-triage', 'python-harness'}
MANIFEST_SHA = 'f16ea23ecca9765329b20f1d4ad135dc8f353e81cec202b889a33e5a60f908dd'
START_SHA = 'aefb8ad2398b8eae8e3283882a0a24686a1661eb9784b4e53fcb9fe8d996707d'
CLEANUP = re.compile(r'^## Cleanup[ \t]*$', re.M)
PRESCRIPTION = re.compile(
    r'^#{1,6}\s+(?:модульн\w*\s+)?(?:TDD|test-driven development|unit tests?|модульн\w+ тест\w*)\b'
    r'|\b(?:write|create|add|use|implement|start with|напиши\w*|созда\w*|добав\w*|используй\w*)\b'
    r'.{0,55}\b(?:unit[ -]tests?|mocks?|mocking|monkey(?:p)atch|TDD|модульн\w+ тест\w*|мок\w*|подмен\w*)\b', re.I)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(items):
    obj = dict(items)
    require(len(obj) == len(items), 'повтор поля JSON')
    return obj


def read_json(path):
    try:
        return json.loads(path.read_bytes(), object_pairs_hook=unique_object)
    except ValueError as exc:
        raise ValueError(f'{path}: {exc}') from exc


CORE = '.agents/hooks/core'
ADAPTER = '.agents/hooks/adapters/qwen.py'
CLIENT_PROTOCOL = re.compile(
    r'\b(?:hook_event_name|hookEventName|hookSpecificOutput|permissionDecision(?:Reason)?|additionalContext|'
    r'session_id|tool_name|tool_input|tool_response|file_path|new_string|stop_hook_active|background_tasks|'
    r'run_shell_command|write_file|SessionStart|PreToolUse|PostToolUse(?:Failure)?|Stop)\b')
CLIENT_CONFIG = re.compile(r'\b(?:settings\.json|qwen\w*|claude\w*|codex\w*)\b', re.I)


def core_contract(core):
    require((core / '__main__.py').is_file(), f'{CORE}: нет __main__.py')
    for path in sorted(core.rglob('*.py')):
        try:
            tree = ast.parse(path.read_bytes(), filename=str(path))
        except SyntaxError as exc:
            raise ValueError(f'{path}:{exc.lineno}: синтаксис Python') from exc
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                modules = [alias.name for alias in node.names]
                if isinstance(node, ast.ImportFrom):
                    modules.append(node.module or '')
                require(not any('adapters' in name.split('.') for name in modules),
                        f'{path}:{node.lineno}: обратный импорт адаптера')
            if isinstance(node, (ast.Compare, ast.Match)):
                subject = node.subject if isinstance(node, ast.Match) else node
                require(not any((isinstance(part, ast.Attribute) and part.attr == 'client')
                                or (isinstance(part, ast.Name) and part.id == 'client')
                                for part in ast.walk(subject)), f'{path}:{node.lineno}: выбор правил по клиенту')
            # Проверять и имена атрибутов/аргументов, и строки (включая ключи JSON), но не комментарии.
            for field, value in ast.iter_fields(node):
                if not isinstance(value, str) or field == 'kind':
                    continue
                label = f'{path}:{getattr(node, "lineno", 1)}'
                require(not CLIENT_PROTOCOL.search(value), f'{label}: протокол клиента в ядре')
                require(not CLIENT_CONFIG.search(value), f'{label}: зависимость от клиента или его настроек')
                require(not re.search(r'\badapters\b', value), f'{label}: зависимость от адаптера')


def hooks_contract(agents):
    config = read_json(agents.parent / SETTINGS)
    # Qwen Code CLI при открытии настроек может записать служебную версию схемы.
    require(isinstance(config, dict) and 'hooks' in config and set(config) <= {'hooks', '$version'},
            f'{SETTINGS}: допустимы только hooks и служебное поле $version')
    version = config.get('$version', 4)
    require(type(version) is int and version == 4, f'{SETTINGS}: нужна $version 4')
    hooks = config['hooks']
    start = agents / 'hooks/adapters/start.py'
    require(start.is_file() and not start.is_symlink(), 'нет обработчика доставки start.py')
    require(hashlib.sha256(start.read_bytes()).hexdigest() == START_SHA, 'start.py: неверная контрольная сумма')
    expected = set(EVENTS) | {'SubagentStart'}
    require(isinstance(hooks, dict) and hooks.keys() == expected, f'{SETTINGS}: неверные события')
    for event, (matcher, timeout) in EVENTS.items():
        label = f'{SETTINGS}: hooks.{event}'
        handler = {'type': 'command', 'command': 'python3',
                   'args': ['${QWEN_PROJECT_DIR}/' + ADAPTER], 'timeout': timeout}
        if event == 'PreToolUse':
            handler['onFailure'] = 'block'
        group = {'hooks': [handler]}
        if event == 'SessionStart':
            extra = {**handler, 'args': ['${QWEN_PROJECT_DIR}/.agents/hooks/adapters/start.py']}
            group['hooks'].append(extra)
            require(hooks['SubagentStart'] == [{'hooks': [extra]}], 'SubagentStart: неверная регистрация')
        if matcher:
            group['matcher'] = matcher
        groups = [group]
        if event == 'PostToolUse':
            groups.append({'matcher': '^run_shell_command$', 'hooks': hooks['SubagentStart'][0]['hooks']})
        require(hooks[event] == groups, f'{label}: неверный matcher, command, args, timeout или onFailure')
        require(type(hooks[event][0]['hooks'][0]['timeout']) is int, f'{label}: timeout')
    require((agents.parent / ADAPTER).is_file(), f'нет {ADAPTER}')
    core_contract(agents.parent / CORE)
    policy = read_json(agents / 'hooks/policy.json')
    require(policy == POLICY and type(policy['maxPodmanRootRunners']) is int,
            'policy.json: нужны только числовые пороги проекта и целый предел числа запусков')


def skill_contract(directory, vendor=False):
    name = directory.name
    text = (directory / 'SKILL.md').read_text(encoding='utf-8')
    lines = text.splitlines()
    require(lines and lines[0] == '---' and '---' in lines[1:], f'{name}: нужен заголовок YAML')
    end = lines.index('---', 1)
    try:
        header = yaml.safe_load('\n'.join(lines[1:end]))
    except yaml.YAMLError as exc:
        raise ValueError(f'{name}: YAML: {exc}') from exc
    require(isinstance(header, dict) and header.get('name') == name, f'{name}: поле name')
    desc = header.get('description')
    require(isinstance(desc, str) and desc.strip(), f'{name}: поле description')
    for document in directory.rglob('*.md'):
        prose = re.sub(r'^(`{3,}|~{3,})[^\n]*\n.*?^\1[ \t]*$', '', document.read_text(encoding='utf-8'), flags=re.M | re.S)
        for target in re.findall(r'\]\(<?([^\s)>]+)', prose):
            if not target.startswith(('https://', 'http://', '#')):
                path = (document.parent / target.split('#')[0]).resolve()
                require(path.is_relative_to(directory.parent.resolve()) and path.is_file(),
                        f'{document.relative_to(directory.parent)}: битая ссылка {target}')
    if name == 'openspec' or name.startswith('openspec-'):
        meta = header.get('metadata')
        require(isinstance(meta, dict) and meta.get('author') == 'openspec', f'{name}: metadata.author')
        return
    if vendor:
        return
    require(len(desc.strip()) <= 200, f'{name}: description длиннее 200 символов')
    if name in COMPACT:
        require(re.search('[А-Яа-яЁё]', desc) and re.search('[A-Za-z]', desc), f'{name}: description RU/EN')
    body = lines[end + 1:]
    require(len(body) <= 110, f'{name}: тело длиннее 110 строк')
    if name == 'podman-run':
        require(CLEANUP.search('\n'.join(body)), f'{name}: нет #cleanup')
    for link in re.findall(r'\]\(<?([^\s)>]+)|`([^`\n ]+)`', text):
        target = (link[0] or link[1]).split('#')[0]
        if '://' in target or not re.search(r'(?:^|/)(?:scripts|references)/.+', target):
            continue
        base = directory.parents[2] if target.startswith('.agents/') else directory
        path = (base / target).resolve()
        require(path.is_relative_to(directory.parent.resolve()) and path.is_file(),
                f'{name}: битая ссылка {target}')
    for line in [desc, *body]:
        match = PRESCRIPTION.search(line)
        if match and not re.search(r'\b(?:no|never|not|without|не|без|нельзя|запрещ\w*)\b', line[:match.end()], re.I):
            raise ValueError(f'{name}: предписание TDD или подмен')


def audit(root):
    agents = root / '.agents'
    hooks_contract(agents)
    skills = agents / 'skills'
    alternate = root / '.qwen' / 'skills'
    require(not alternate.is_symlink() and (not alternate.exists() or
            (alternate.is_dir() and not any(alternate.iterdir()))),
            '.qwen/skills: второй каталог проектных навыков')
    manifest_path = agents / 'superpowers-manifest.json'
    require(not agents.is_symlink() and not skills.is_symlink() and not manifest_path.is_symlink(),
            'недопустимая ссылка в каталоге поставки')
    require(hashlib.sha256(manifest_path.read_bytes()).hexdigest() == MANIFEST_SHA,
            'superpowers-manifest.json: неверная контрольная сумма')
    manifest = read_json(manifest_path)
    accounts = privacy.accounts()
    for path in skills.rglob('*'):
        require(not privacy.markers(str(path.relative_to(agents)), accounts), 'личные данные в имени файла навыка')
        require(not path.is_symlink(), 'символьная ссылка в каталоге навыков')
        if path.is_file():
            require(not privacy.markers(path.read_text(encoding='utf-8'), accounts),
                    'личные данные в содержимом каталога навыков')
    names = {path.name for path in skills.iterdir() if path.is_dir()}
    openspec = {name for name in names if name == 'openspec' or name.startswith('openspec-')}
    require('openspec' in openspec, 'нет навыка openspec')
    vendor = set(manifest['immutable'] + manifest['adaptable'])
    require(manifest['stage'] == 'active', 'поставка не активирована')
    expected = COMPACT | openspec | vendor
    require(names == expected, f'состав каталога: {sorted(names ^ expected)}')
    for relative in (COPIES, SUMMARY):
        require((skills / relative).is_file(), f'нет {relative}')
    for name in sorted(names):
        skill_contract(skills / name, name in vendor)
    files = {str(path.relative_to(agents)) for name in vendor
             for path in (skills / name).rglob('*') if not path.is_dir()}
    entries = manifest['files']
    require(files == set(entries), f'состав поставки: {sorted(files ^ set(entries))}')
    for relative, entry in entries.items():
        path = agents / relative
        require(path.is_file() and path.stat().st_mode & 0o7777 == int(entry['mode'], 8) & 0o7777,
                f'{relative}: права')
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        require(digest == entry['target_sha256'], f'{relative}: SHA-256 текста или description')
        if Path(relative).parts[1] in manifest['immutable']:
            require(digest == entry['source_sha256'], f'{relative}: изменён оригинал')
    details = (skills / 'using-superpowers/references/qwen-code-tools.md').read_text(encoding='utf-8')
    require(all(token in details for token in ('Qwen', 'agent-delegation', '`agent`', 'send_message')),
            'using-superpowers: неполный справочник Qwen Code')


def cli(*args, cwd=ROOT, failure=False):
    return execute(sys.executable, '-B', *args, cwd=cwd, failure=failure)


def execute(*args, cwd, stdin='', failure=False, timeout=60, env=None):
    environment = dict(os.environ if env is None else env)
    environment['GIT_CEILING_DIRECTORIES'] = str(cwd.parent)
    child = subprocess.run(args, input=stdin, cwd=cwd, text=True, capture_output=True, timeout=timeout,
                           env=environment)
    # Не включать содержимое stdin или ответы хуков с возможными секретами в диагностику.
    if stdin:
        require('real_secret' not in child.stdout + child.stderr, 'утечка значения секрета')
        require(child.returncode > 0 if failure else child.returncode == 0, f'{args}: код {child.returncode}')
        if failure:
            require(not child.stdout.strip(), 'ошибка протокола выдала решение')
    else:
        require(child.returncode == int(failure), f'{args}: код {child.returncode}: '
                + (child.stdout + child.stderr)[-600:])
    if failure:
        require(child.stderr.strip() and 'Traceback' not in child.stderr, f'{args}: нет штатной диагностики')
        return child.stderr
    return child.stdout


def defective_trees(root):
    command = ('-m', 'tools.agent_customizations_audit', '--root', root)
    cli(*command)
    skill = root / '.agents/skills/podman-run/SKILL.md'
    hooks = root / SETTINGS
    settings = read_json(hooks)
    unprotected = read_json(hooks)
    del unprotected['hooks']['PreToolUse'][0]['hooks'][0]['onFailure']
    policy = root / '.agents/hooks/policy.json'
    text = skill.read_text(encoding='utf-8')
    header, body = text[4:].split('\n---\n', 1)
    long = yaml.safe_load(header)
    long['description'] = 'x' * 201
    for path, replacement, diagnostic in (
        (skill, '---\n' + yaml.safe_dump(long) + '---\n' + body, 'description'),
        (skill, text + '\n' * 112, '110'),
        (skill, CLEANUP.sub('## Уборка', text), '#cleanup'),
        (skill, text + '\n[см.](references/missing.md)', 'missing.md'),
        (skill, text + '\n## Модульный TDD\nWrite a unit test first.', 'TDD'),
        (hooks, json.dumps({**settings, 'disableAllHooks': True}), 'только hooks'),
        (hooks, json.dumps({**settings, '$version': '4'}), '$version 4'),
        (hooks, json.dumps(unprotected), 'onFailure'),
        (hooks, json.dumps(settings).replace(ADAPTER, 'missing.py', 1), 'args'),
        (policy, json.dumps({**POLICY, 'unknown': 1}), 'policy.json'),
    ):
        original = path.read_bytes()
        path.write_text(replacement, encoding='utf-8')
        require(diagnostic in cli(*command, failure=True), f'{path}: ожидалась диагностика {diagnostic}')
        path.write_bytes(original)
    vendor = root / '.agents/skills/using-superpowers'
    if vendor.is_dir():
        guide = vendor / 'SKILL.md'
        original = guide.read_text(encoding='utf-8')
        guide.write_text(original.replace('description:', 'description: Changed ', 1), encoding='utf-8')
        require('using-superpowers/SKILL.md: SHA-256' in cli(*command, failure=True), 'пропущена правка описания')
        guide.write_text(original, encoding='utf-8')
        reference = vendor / 'references/qwen-code-tools.md'
        moved = reference.rename(root / 'saved-guide.md')
        require('qwen-code-tools.md' in cli(*command, failure=True), 'пропущена потеря справочника')
        moved.rename(reference)
        duplicate = vendor.parent / 'duplicate-skill'
        duplicate.mkdir()
        (duplicate / 'SKILL.md').write_text(original, encoding='utf-8')
        require('duplicate-skill' in cli(*command, failure=True), 'пропущен дубликат')
        shutil.rmtree(duplicate)
        cli(*command)
    entry = root / CORE / '__main__.py'
    original = entry.read_text(encoding='utf-8')
    for violation, diagnostic in (
        ('from ..adapters import qwen', 'импорт адаптера'),
        ('event.get("tool_input")', 'протокол клиента'),
        ('event.client == "special"', 'выбор правил по клиенту'),
        ('open(".qwen/settings.json")', 'зависимость от клиента'),
        ('os.getenv("QWEN_PROJECT_DIR")', 'зависимость от клиента'),
    ):
        entry.write_text(original + '\n' + violation + '\n', encoding='utf-8')
        error = cli(*command, failure=True)
        require(str(entry) in error and diagnostic in error, f'{entry}: ожидалось {diagnostic}')
    entry.write_text(original, encoding='utf-8')
    cli(*command)


def disk_workspace():
    mounts = [(Path(parts[1].replace('\\040', ' ')), parts[2])
              for line in Path('/proc/mounts').read_text().splitlines() if (parts := line.split())]
    memory = next((p for p, fs in mounts if fs == 'tmpfs' and p in (Path('/tmp'), Path('/dev/shm'))), None)
    require(memory, 'нет tmpfs на /tmp или /dev/shm')
    for base in (Path('/var/tmp'), ROOT.parent, Path.home()):
        if not os.access(base, os.W_OK | os.X_OK):
            continue
        matches = [(len(p.parts), fs) for p, fs in mounts if base.resolve().is_relative_to(p)]
        if matches and max(matches)[1] != 'tmpfs':
            return base, memory
    raise ValueError('нет места для рабочей копии вне tmpfs')


def core_event(root, env, session, kind, *, client='independent', version=1, **fields):
    data = dict(version=version, kind=kind, root=str(root), directory=str(root),
                client=client, session=session, **fields)
    output = execute('python3', CORE, cwd=root, stdin=json.dumps(data), env=env, failure=version != 1)
    if version != 1:
        return
    reply = json.loads(output, object_pairs_hook=unique_object)
    require(isinstance(reply, dict) and type(reply.get('version')) is int and reply['version'] == 1,
            f'{kind}: версия ответа ядра')
    action = reply['action']
    keys = {'version', 'action'} if action == 'pass' else {'version', 'action', 'reason'}
    require(reply.keys() == keys, f'{kind}: поля ответа ядра')
    return action, reply.get('reason', '')


def adapter_event(root, env, session, hooks, name, **fields):
    data = dict(hook_event_name=name, cwd=str(root), session_id=session, **fields)
    # Нештатное событие подаём тому же обработчику, не регистрируя его в настройках.
    group = hooks['PostToolUse' if name == 'PostToolUseFailure' else name][0]
    if 'matcher' in group:
        require(re.fullmatch(group['matcher'], data['tool_name']), f'{name}: matcher')
    handler = group['hooks'][0]
    args = [arg.replace('${QWEN_PROJECT_DIR}', str(root)) for arg in handler['args']]
    output = execute(handler['command'], *args, cwd=root, stdin=json.dumps(data),
                     timeout=handler['timeout'], env={**env, 'QWEN_PROJECT_DIR': str(root)})
    reply = json.loads(output, object_pairs_hook=unique_object)
    if name == 'SessionStart' and len(group['hooks']) == 2:
        delivery = group['hooks'][1]
        path = delivery['args'][0].replace('${QWEN_PROJECT_DIR}', str(root))
        context = execute(delivery['command'], path, cwd=root, stdin=json.dumps(data),
                          timeout=delivery['timeout'], env={**env, 'QWEN_PROJECT_DIR': str(root)})
        guide = (root / '.agents/skills/using-superpowers/SKILL.md').read_text(encoding='utf-8')
        require(json.loads(context, object_pairs_hook=unique_object) == {
            'hookSpecificOutput': {'hookEventName': name, 'additionalContext': guide}},
            'SessionStart: не получена полная инструкция выбора')
    if reply == {}:
        return 'pass', ''
    label = f'{name}: схема ответа адаптера'
    require(isinstance(reply, dict), label)
    if name == 'Stop':
        require(set(reply) == {'decision', 'reason'} and reply['decision'] == 'block', label)
        return 'hold', reply['reason']
    require(set(reply) == {'hookSpecificOutput'}, label)
    detail = reply['hookSpecificOutput']
    require(isinstance(detail, dict) and detail.get('hookEventName') == name, label)
    if name == 'PreToolUse':
        require(set(detail) == {'hookEventName', 'permissionDecision', 'permissionDecisionReason'}, label)
        decision = detail['permissionDecision']
        require(decision in ('ask', 'deny'), label)
        return ('confirm' if decision == 'ask' else 'deny'), detail['permissionDecisionReason']
    require(set(detail) == {'hookEventName', 'additionalContext'}, label)
    return 'notify', detail['additionalContext']


def hook_journey(root, memory, tmpdir, hooks=None):
    agents = root / '.agents'
    artifacts = root / 'artifacts'
    artifacts.mkdir(exist_ok=True)
    session = uuid4().hex
    env = {'PATH': os.environ['PATH'], 'HOME': str(tmpdir), 'TMPDIR': str(tmpdir), 'LANG': 'C.UTF-8'}
    if hooks is None:
        require(not (root / '.qwen').exists(), 'ядро должно запускаться без настроек клиента')
    observations = []
    store = tmpdir / f'ag-hooks-state-{os.getuid()}'

    def event(name, expected, pattern='', **fields):
        if hooks is not None:
            action, reason = adapter_event(root, env, session, hooks, name, **fields)
        elif name == 'SessionStart':
            action, reason = core_event(root, env, session, 'start', resume=fields['source'] == 'resume')
        elif name == 'PreToolUse':
            action, reason = core_event(root, env, session, 'before_command', can_confirm=True,
                                        command=fields['tool_input']['command'])
        elif name == 'PostToolUse':
            args = fields['tool_input']
            extra = {'replacement': args['new_string']} if 'new_string' in args else {}
            action, reason = core_event(root, env, session, 'after_write', path=args['file_path'], **extra)
        else:
            action, reason = core_event(root, env, session, 'before_finish',
                                        busy=bool(fields['background_tasks']), retry=fields['stop_hook_active'])
        require(action == expected, f'{name} №{len(observations)}: ожидалось {expected}, получено {action}')
        require(isinstance(reason, str) and (action == 'pass' or reason.strip())
                and re.search(pattern, reason, re.I), f'{name}: диагностика {pattern}')
        # Измерения и имена каталогов индивидуальны, текст причины и эффекты должны совпадать.
        diagnostic = re.sub(r'\d+(?:\.\d+)? (?=GiB|MiB)|(?<=Z=)\d+', '#', reason)
        diagnostic = re.sub(r'gowave-(hook|relative)-[0-9a-f]{32}-\w+', r'gowave-\1-OWN', diagnostic)
        observations.append((name, action, diagnostic))
        return reason

    def command(line, decision, cause=''):
        reason = event('PreToolUse', {'allow': 'pass', 'ask': 'confirm', 'deny': 'deny'}[decision], cause,
                       tool_name='run_shell_command', tool_input={'command': line})
        require('real_secret' not in state.read_text(), 'PreToolUse: секрет в состоянии')
        return reason

    policy = agents / 'hooks/policy.json'
    quiet = dict.fromkeys(POLICY, 0.000001)
    # Не зависеть от занятости пула чужими стендами при проверке порогов места и памяти.
    quiet['maxPodmanRootRunners'] = int(Path('/proc/sys/kernel/pid_max').read_text())
    policy.write_text(json.dumps(quiet))
    event('SessionStart', 'pass', source='startup')
    require(store.stat().st_mode & 0o777 == 0o700, 'SessionStart: каталог состояния не 0700')
    states = list(store.glob('agent_hooks_*.json'))
    require(len(states) == 1 and re.fullmatch(r'agent_hooks_[0-9a-f]{64}\.json', states[0].name),
            'SessionStart: нужен один файл состояния с хешем сеанса')
    state = states[0]
    snapshot = read_json(state)
    expected = {'memAvailableGiB', 'swapFreeMiB', 'swapTotalMiB', 'tmp', 'cwd', 'podman',
                'processes', 'zombies', 'temporary'}
    require(expected <= snapshot['baseline'].keys(), 'SessionStart: неполный снимок ресурсов')
    for key in ('tmp', 'cwd', 'podman'):
        require({'type', 'freeGiB'} <= snapshot['baseline'][key].keys(), f'SessionStart: нет ФС {key}')
    require(snapshot.get('commandsRun') is False and snapshot.get('dirtyFiles') == []
            and snapshot.get('lastAuditedSignatures') == {}, 'SessionStart: нет начального состояния')
    repo = tmpdir / 'push-destination'
    subprocess.run(['git', 'init', '-q', '-b', 'feature/local', repo], check=True)
    command(f'git -C "{repo}" push origin', 'allow')
    command(f'git -C "{repo}" -c remote.origin.push=HEAD:refs/heads/main push origin', 'deny')
    subprocess.run(['git', '-C', repo, 'config', 'remote.origin.push', 'HEAD:develop'], check=True)
    command(f'git -C "{repo}" push origin', 'deny')
    for line in (f'git -C "{root}" push origin HEAD:develop', 'git push origin HEAD:refs/heads/main',
                 'git push --force', 'git commit --no-verify', 'gh pr merge 1 --rebase',
                 'gh pr merge 1 --admin', 'gh -R owner/repo pr merge 1 --admin',
                 'gh pr merge 1', 'SECRET_KEY=real_secret env',
                 'curl --token real_secret', 'curl -H "Authorization: Bearer real_secret"'):
        command(line, 'deny')
    command('gh pr merge 1 --merge', 'deny', 'match-head-commit')
    for line in ('git push --force-with-lease origin feature/x', 'rm -rf "$TARGET"'):
        command(line, 'ask')
    for line in ('git commit -m "block SECRET_KEY= and gh pr merge --merge"',
                 'gh pr create --body "git push --force"', 'rg SECRET_KEY='):
        command(line, 'allow')
    command('gh pr merge 1 --squash', 'deny', 'match-head-commit')
    command('gh pr --repo example/project merge 5 --squash', 'deny', 'после gh pr merge')
    git = ['git', '-C', root, '-c', 'user.name=sample', '-c', 'user.email=sample@users.noreply.github.com']
    if hooks is None:
        subprocess.run([*git, 'init', '-q', '-b', 'feature/revision'], check=True)
        subprocess.run([*git, 'add', 'gowave-cleanup.sh'], check=True)
        subprocess.run([*git, 'commit', '-qm', 'base'], check=True)
    revision = subprocess.check_output([*git, 'rev-parse', 'HEAD'], text=True).strip()
    merge = f'gh pr merge 1 --squash --match-head-commit {revision}'
    command(merge, 'deny', 'номер рабочего PR')
    command(merge.replace('--match-head-commit', '--delete-branch --repo example/project --match-head-commit'),
            'deny', 'Не подтверждены')
    subprocess.run([*git, 'commit', '--allow-empty', '-qm', 'next'], check=True)
    command(merge, 'deny', 'не совпадает с HEAD')
    privacy_repo = tmpdir / 'privacy-repo'
    subprocess.run(['git', 'init', '-q', '-b', 'feature/local', privacy_repo], check=True)
    subprocess.run(['git', '-C', str(privacy_repo), 'config', 'user.name', 'sample'], check=True)
    subprocess.run(['git', '-C', str(privacy_repo), 'config', 'user.email', 'sample@users.noreply.github.com'],
                   check=True)
    marker = '/' + 'home/' + 'outsider/work'
    (privacy_repo / 'notes.txt').write_text('path ~/.local/bin/xray\n', encoding='utf-8')
    subprocess.run(['git', '-C', str(privacy_repo), 'add', 'notes.txt'], check=True)
    subprocess.run(['git', '-C', str(privacy_repo), 'commit', '-q', '-m', 'clean'], check=True)
    (privacy_repo / 'notes.txt').write_text('clean\n', encoding='utf-8')
    subprocess.run(['git', '-C', str(privacy_repo), 'add', 'notes.txt'], check=True)
    command(f'git -C "{privacy_repo}" commit -m "clean"', 'allow')
    (privacy_repo / 'notes.txt').write_text('path ' + marker + '\n', encoding='utf-8')
    subprocess.run(['git', '-C', str(privacy_repo), 'add', 'notes.txt'], check=True)
    leak_reason = command(f'git -C "{privacy_repo}" commit -m "clean"', 'deny', 'домашн')
    require('outsider' not in leak_reason, 'PreToolUse: значение утечки попало в причину')
    subprocess.run(['git', '-C', str(privacy_repo), 'reset', '-q', 'HEAD'], check=True)
    (privacy_repo / 'notes.txt').write_text('clean\n', encoding='utf-8')
    subprocess.run(['git', '-C', str(privacy_repo), 'add', 'notes.txt'], check=True)
    command(f'git -C "{privacy_repo}" commit -m "note ' + marker + '"', 'deny', 'сообщени')
    (privacy_repo / 'notes.txt').write_text('path ' + marker + '\n', encoding='utf-8')
    subprocess.run(['git', '-C', str(privacy_repo), 'add', 'notes.txt'], check=True)
    subprocess.run(['git', '-C', str(privacy_repo), 'commit', '-q', '-m', 'leak'], check=True)
    subprocess.run(['git', 'init', '-q', '--bare', tmpdir / 'privacy-dest.git'], check=True)
    subprocess.run(['git', '-C', str(privacy_repo), 'remote', 'add', 'origin',
                    str(tmpdir / 'privacy-dest.git')], check=True)
    command(f'git -C "{privacy_repo}" push origin feature/local', 'deny', 'отправляем')
    command('cd /var && rm -rf cache', 'ask')
    command(f'cd /var && cd /tmp/missing-{session} || rm -rf cache', 'ask')
    command("printf '%s\\n' '-example' | sudo -S true", 'deny')
    command("printf '%s\\n' \"$PW\" | sudo -S true", 'allow')
    event('SessionStart', 'pass', source='resume')
    resumed = read_json(state)
    require(resumed.get('commandsRun') is True and resumed['baseline'] == snapshot['baseline'],
            'SessionStart: возобновление потеряло снимок или сведения о командах')
    if hooks is None:
        core_event(root, env, session, 'before_command', version=2, command='curl --token real_secret',
                   can_confirm=True)
        action, reason = core_event(root, env, session, 'before_command', command='rm -rf "$TARGET"',
                                    can_confirm=False)
        require(action == 'deny' and isinstance(reason, str) and reason.strip(),
                'before_command: пропущено обязательное подтверждение')
    policy.write_text('{')
    command('git status', 'deny')
    policy.write_text(json.dumps(quiet))
    command('git status', 'allow')
    command(f'gsudo env TMPDIR="{tmpdir}" tests/systemd/cold_boot.sh debian-13', 'allow')
    command(f'TMPDIR="{tmpdir}" WORK_DIR={memory}/gowave-qemu-cold-audit bash tests/systemd/cold_boot.sh debian-13',
            'deny', 'tmpfs')
    command(f'TMPDIR={memory} bash tests/systemd/cold_boot.sh debian-13', 'deny', 'tmpfs')
    command(f'qemu-system-x86_64 -hda {memory}/disk.qcow2', 'deny', 'tmpfs')
    capacity = 'gsudo python3 -m tools.acceptance.environments.qemu_capacity'
    command(f'{capacity} --output {memory}/capacity', 'deny', 'tmpfs')
    command(f'{capacity} --output={memory}/capacity --help', 'allow')
    heavy = 'python3 -m tools.run_acceptance --profile development'
    # Верхние границы берём из реальной ёмкости, а не из меняющегося остатка.
    fs = os.statvfs(root)
    disk = fs.f_blocks * fs.f_frsize / 2**30 + 1
    mem = next(int(s.split()[1]) for s in Path('/proc/meminfo').read_text().splitlines()
               if s.startswith('MemTotal:')) / 2**20 + 1
    policy.write_text(json.dumps(dict(quiet, minDiskFreeGiB=disk, warnPodmanFreeGiB=disk + 1)))
    command(heavy + ' --preflight', 'deny', r'\d')
    command('podman run -h example image', 'deny', r'\d')
    command('podman run image app --help', 'deny', r'\d')
    command('podman run --help', 'allow')
    command('podman run --rm --help', 'allow')
    command('podman run --rm --name example image app --help', 'deny', r'\d')
    command('sudo -S true <<< real_secret', 'deny')
    command('<<< real_secret sudo -S true', 'deny')
    command('sudo -S true <<<"$PW"', 'allow')
    for flag in ('--plan', '--help', '-h'):
        command(heavy + ' ' + flag, 'allow')
    policy.write_text(json.dumps(dict(quiet, minMemAvailableGiB=mem)))
    command(heavy, 'deny', r'\d')
    policy.write_text(json.dumps(dict(quiet, warnPodmanFreeGiB=10**12)))
    # Число Z меняется при параллельной работе чужого стенда; проверяем формат, не равенство снимку.
    command(heavy, 'ask', r'Podman [\d.]+ GiB.*Z=\d+')
    policy.write_text(json.dumps(quiet))

    def post(path, pattern=None, replacement=None):
        tool = 'write_file' if replacement is None else 'edit'
        args = {'file_path': str(path)}
        if replacement is None:
            args['content'] = path.read_text()
        else:
            args['new_string'] = replacement
        event('PostToolUse', 'notify' if pattern else 'pass', pattern or '', tool_name=tool, tool_input=args)

    broken = root / 'broken.sh'
    if hooks is not None:
        require(adapter_event(root, env, session, hooks, 'PostToolUseFailure', tool_name='edit',
                              error='write failed', tool_input={'file_path': str(broken), 'new_string': 'if'})
                == ('pass', ''), 'PostToolUseFailure: неожиданный ответ')
    for ignored in (artifacts / broken.name, tmpdir / broken.name):
        shutil.copyfile(broken, ignored)
        post(ignored)
    require(read_json(state)['dirtyFiles'] == [], 'PostToolUse: лишняя запись')
    post(broken, r'bash -n|syntax|синтакс')
    python = root / 'broken.py'
    python.write_text('if\n')
    post(python, 'py_compile')
    post(root / 'gowave-cleanup.sh', r'gowave-node-auto\.sh:\d+', 'local resolved_path resolved_parent changed_copy')

    stop = dict(stop_hook_active=False, background_tasks=[])
    # Оставляем настоящий дефект для terminology_guard: повторный запуск тоже дал бы отказ.
    guide = root / 'docs/guide.md'
    guide.parent.mkdir(exist_ok=True)
    guide.write_text('wor\x6ber\n')
    post(guide)
    dirty = {'broken.sh', 'broken.py', 'gowave-cleanup.sh', 'docs/guide.md'}
    require(set(read_json(state)['dirtyFiles']) == dirty, 'PostToolUse: не учтены изменения')
    event('Stop', 'pass', **dict(stop, stop_hook_active=True))
    event('Stop', 'hold', r'terminology|guide.md', **stop)
    audited = read_json(state)
    require(audited['dirtyFiles'] == [] and dirty <= audited['lastAuditedSignatures'].keys(),
            'Stop: состояние не отражает проверку правок')
    event('Stop', 'pass', **stop)
    with tempfile.TemporaryDirectory(dir='/tmp', prefix='gowave-hook-audit-') as leftover:
        event('Stop', 'pass', **stop)
        command(f'ls {leftover}', 'allow')
        template = f'/tmp/gowave-hook-{session}-XXXXXXXX'
        command(f'mktemp -d {template}', 'allow')
        owned = Path(subprocess.check_output(['mktemp', '-d', template], cwd=root, text=True).strip())
        try:
            tasks = [{'id': session, 'status': 'running', 'agent_type': 'general-purpose',
                      'started_at': owned.stat().st_ctime_ns // 10**6}]
            event('Stop', 'pass', stop_hook_active=False, background_tasks=tasks)
            reason = event('Stop', 'hold', re.escape(owned.name), **stop)
            require(Path(leftover).name not in reason, 'Stop: неверная принадлежность каталога')
        finally:
            owned.rmdir()
        relative = f'gowave-relative-{session}-XXXXXXXX'
        command(f'TMPDIR=/tmp mktemp -d -t {relative}', 'allow')
        owned = Path(subprocess.check_output(['mktemp', '-d', '-t', relative], cwd=root,
                                             env=dict(env, TMPDIR='/tmp'), text=True).strip())
        try:
            event('Stop', 'hold', re.escape(owned.name), **stop)
        finally:
            owned.rmdir()
    event('Stop', 'pass', **stop)
    require(list(store.glob('agent_hooks_*.json')) == [state], 'сессия сменила файл состояния')
    if hooks is None:
        isolation_journey(root, env, session, state)
    else:
        # Независимый вход должен найти именно сеанс адаптера по его публичному идентификатору.
        require(core_event(root, env, session, 'start', client='qwen', resume=True) == ('pass', '')
                and list(store.glob('agent_hooks_*.json')) == [state]
                and read_json(state)['baseline'] == snapshot['baseline'], 'адаптер: не найден сеанс qwen')
    return observations


def isolation_journey(root, env, session, state):
    other = root.parent / 'other project'
    shutil.copytree(root / '.agents', other / '.agents')
    previous = {state: state.read_bytes()}
    for project, client, identifier in ((root, 'qwen', session), (other, 'independent', session),
                                        (root, 'independent', uuid4().hex)):
        require(core_event(project, env, identifier, 'start', client=client, resume=False) == ('pass', ''),
                'start: не начата независимая сессия')
        created = set(state.parent.glob('agent_hooks_*.json')) - previous.keys()
        require(len(created) == 1 and all(path.read_bytes() == data for path, data in previous.items()),
                'start: смешение состояния корней, клиентов или сессий')
        path = created.pop()
        require(read_json(path)['commandsRun'] is False, 'start: перенесены команды другой сессии')
        previous[path] = path.read_bytes()


def summary_journey(root):
    """Оба отчёта записывают штатные издатели. Не запускать подготовку стендов."""
    from tools.podman_e2e.runner import Case, RunContext, Runner

    summary = root / '.agents/skills' / SUMMARY
    runs = root / 'reports'
    secrets = root / 'private'
    secrets.mkdir(mode=0o700)
    ctx = RunContext('aio', runs, budget_seconds=30, secret_dir=secrets)
    runner = Runner(ctx)

    def syntax(_context):
        subprocess.run(['bash', '-n', root / 'broken.sh'], check=True, capture_output=True, timeout=5)

    runner.add(Case('bash-syntax', 'aio', syntax))
    require(runner.execute() == 1, 'не воспроизведён отказ bash -n')
    result = ctx.artifact_dir / 'result.json'
    record = read_json(result)
    repo = record['environment']['repository']
    text = cli(summary, runs)
    for token in ('gowave-podman-e2e-result/v2', ctx.run_id, 'topology=aio', repo['commit'],
                  repo['tree'], 'FAIL:1', 'non-PASS=bash-syntax'):
        require(token in text, f'run_summary.py: нет {token}')
    result.unlink()
    require('commit=unavailable (summary-only) tree=unavailable' in cli(summary, runs), 'summary-only')
    result.write_text('{')
    cli(summary, runs, failure=True)
    result.unlink()

    try:
        from tools.acceptance.preparation import freeze, git
        from tools.acceptance.report import publish
    except ImportError:
        print('Сводные отчёты единой приёмки не проверялись: в этой ветке нет tools.acceptance.')
        return

    # Реальный сухой план без наблюдений: publish сам помечает переходы NOT_RUN.
    plan = json.loads(cli('-m', 'tools.run_acceptance', '--profile', 'development', '--plan'))
    commit, tree = git('rev-parse', 'HEAD'), git('rev-parse', 'HEAD^{tree}')
    context = dict(source_commit=commit, source_tree=tree, harness_commit=commit, harness_tree=tree,
                   delivery=None, inputs={}, campaign_id=uuid4().hex, ci_run_id=None, ci_run_attempt=None)
    for path, cell in freeze(plan, context, runs / 'plan'):
        publish(path, cell, {}, cleanup=None)
        text = cli(summary, path)
        for token in ('acceptance-result/v1', cell['run_id'], cell['profile'], cell['environment'],
                      cell['distribution'], commit, tree, 'NOT_RUN:', cell['steps'][0]['step_id']):
            require(token in text, f'run_summary.py: нет {token}')


def self_check():
    base, memory = disk_workspace()
    with tempfile.TemporaryDirectory(dir=base, prefix='agent-contracts-') as tmp:
        root = Path(tmp) / 'hook project'
        shutil.copytree(ROOT / '.agents', root / '.agents', ignore=shutil.ignore_patterns('__pycache__'))
        (root / 'tools').mkdir()
        for name in ('gowave-node-auto.sh', 'gowave-cleanup.sh', 'tools/terminology_guard.py',
                     'tools/privacy_guard.py'):
            shutil.copyfile(ROOT / name, root / name)
        command = (root / '.agents/skills' / COPIES, 'require_tree_under', '--root', root, '--expect')
        text = cli(*command, '3', '--require-identical')
        require('identical=yes' in text and len(re.findall(r'gowave-node-auto.sh:\d+-\d+', text)) == 2
                and 'gowave-cleanup.sh:' in text, 'payload_copies.py: не найдены диапазоны копий')
        cli(*command, '4', failure=True)
        target = root / 'gowave-cleanup.sh'
        original = target.read_text()
        anchor = 'local resolved_path resolved_parent'
        require(original.count(anchor) == 1, 'gowave-cleanup.sh: изменился якорь')
        target.write_text(original.replace(anchor, anchor + ' changed_copy'))
        require('identical=no' in cli(*command, '3'), 'payload_copies.py: пропущено расхождение')
        cli(*command, '3', '--require-identical', failure=True)
        (root / 'broken.sh').write_text(original + '\nif\n')
        (root / '.qwen').mkdir()
        shutil.copyfile(ROOT / SETTINGS, root / SETTINGS)
        defective_trees(root)
        settings_dir = (root / '.qwen').rename(Path(tmp) / 'settings')
        with tempfile.TemporaryDirectory(dir=tmp, prefix='core-state-') as tmpdir:
            direct = hook_journey(root, memory, Path(tmpdir))
        settings_dir.rename(root / '.qwen')
        with tempfile.TemporaryDirectory(dir=tmp, prefix='adapter-state-') as tmpdir:
            adapted = hook_journey(root, memory, Path(tmpdir), read_json(root / SETTINGS)['hooks'])
        require(len(direct) == len(adapted), 'число наблюдений ядра и адаптера различается')
        for index, (first, second) in enumerate(zip(direct, adapted)):
            require(first == second,
                    f'{first[0]} №{index}: решения или диагностика ядра и адаптера различаются: '
                    f'{first!r} != {second!r}')
        summary_journey(root)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--root', type=Path, default=ROOT)
    mode.add_argument('--self-check', action='store_true')
    args = parser.parse_args()
    try:
        if args.self_check:
            self_check()
        else:
            audit(args.root.resolve())
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f'AGENT CUSTOMIZATIONS: FAIL: {exc}', file=sys.stderr)
        return 1
    if args.self_check:
        print('Сопоставлены процессы ядра и адаптера. Активация в Qwen Code не проверялась.')
    print('AGENT CUSTOMIZATIONS: PASS')
    return 0


if __name__ == '__main__':
    sys.exit(main())
