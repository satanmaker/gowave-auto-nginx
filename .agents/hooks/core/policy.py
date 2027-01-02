"""Политика команд. В состояние попадают только признаки запуска и имена временных каталогов."""

import os
import re
import shlex
import subprocess
from pathlib import Path

from .events import Decision, Event
from . import privacy
from .merge_gate import working_pr
from .resources import heavy, matrix, resource_rule
from .secrets import here_literal, leaks, prints_literal
from .state import session


def segments(line):
    lexer = shlex.shlex(line, posix=True, punctuation_chars=';&|\n()')
    lexer.whitespace = ' \r\t'
    lexer.whitespace_split = True
    lexer.commenters = ''
    group = []
    for token in lexer:
        if re.fullmatch(r'[;&|\n()]+', token):
            if group:
                yield group, token
            group = []
        else:
            group.append(token)
    if group:
        yield group, ''


def unwrap(words):
    env = {}
    sudo_stdin = False
    tokens = iter(words)
    words = []
    for token in tokens:
        if re.match(r'^\d*<<<', token):
            if token.endswith('<<<'):
                next(tokens, None)
        else:
            words.append(token)
    while words:
        if re.match(r'^\w+=', words[0]):
            key, value = words.pop(0).split('=', 1)
            env[key] = value
            continue
        exe = Path(words[0]).name
        if exe not in ('env', 'sudo', 'gsudo', 'nohup', 'nice', 'time', 'command', 'exec'):
            break
        words.pop(0)
        while words and words[0].startswith('-'):
            flag = words.pop(0)
            if flag == '--':
                break
            if exe == 'sudo' and (flag == '--stdin' or re.fullmatch(r'-[a-zA-Z]*S[a-zA-Z]*', flag)):
                sudo_stdin = True
            if words and (flag in ('-u', '-g', '--user', '--group', '-Efile', '--unset', '-p', '--prompt') or
                          (exe == 'nice' and flag in ('-n', '--adjustment'))):
                words.pop(0)
    return env, sudo_stdin, Path(words[0]).name if words else '', words[1:]


def git_args(args):
    opts, overrides = [], []
    args = args.copy()
    while args and args[0].startswith('-'):
        flag = args.pop(0)
        if flag in ('-C', '-c', '--git-dir', '--work-tree', '--namespace', '--config-env') and args:
            value = args.pop(0)
            if flag == '-C':
                opts.extend([flag, value])
            elif flag in ('--git-dir', '--work-tree'):
                opts.append(f'{flag}={value}')
            elif flag != '--namespace':
                overrides.append((flag, value))
        elif flag.startswith(('-C', '--git-dir=', '--work-tree=')):
            opts.append(flag)
        elif flag.startswith('--config-env='):
            overrides.append(('--config-env', flag.split('=', 1)[1]))
    return (opts, overrides), args


def without_text(args, flags):
    remaining = iter(args)
    for arg in remaining:
        if arg in flags:
            next(remaining, None)
        elif arg.partition('=')[0] not in flags:
            yield arg


def git_read(root, opts, *command, missing_ok=False):
    result = subprocess.run(['git', *opts, *command], cwd=root, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=2)
    if result.returncode == 1 and missing_ok:
        return ''
    result.check_returncode()
    return result.stdout.decode()


def implicit_push(root, opts, overrides, remote, branch):
    pattern = r'^(remote\..*\.(push|mirror)|remote\.pushdefault|branch\..*\.(remote|pushremote|merge)|push\.default)$'
    data = git_read(root, opts, 'config', '--null', '--get-regexp', pattern, missing_ok=True)
    values = {}
    for entry in data.split('\0'):
        if entry:
            key, _, value = entry.partition('\n')
            values.setdefault(key, []).append(value)
    # Не передаём параметры -c процессу Git и не читаем значения из --config-env.
    for flag, entry in overrides:
        key, _, value = entry.partition('=')
        parts = key.strip().split('.')
        parts[0], parts[-1] = parts[0].lower(), parts[-1].lower()
        key = '.'.join(parts)
        if re.fullmatch(pattern, key):
            if flag == '--config-env':
                raise ValueError
            values.setdefault(key, []).append(value)
        elif key == 'include.path' or key.startswith('includeif.'):
            raise ValueError

    def last(key, default=None):
        return values.get(key, [default])[-1]

    prefix = f'branch.{branch}.'
    if remote is None:
        remote = last(prefix + 'pushremote') or last('remote.pushdefault') or last(prefix + 'remote')
    if remote is None:
        names = git_read(root, opts, 'remote').splitlines()
        remote = names[0] if len(names) == 1 else 'origin'
    if not remote or '$' in remote or '`' in remote:
        raise ValueError
    if last(f'remote.{remote}.mirror', 'false').lower() not in ('false', 'no', 'off', '0'):
        raise ValueError
    refs = values.get(f'remote.{remote}.push')
    if refs:
        return refs
    mode = last('push.default', 'simple').lower()
    if mode in ('upstream', 'tracking'):
        return values.get(prefix + 'merge', [branch])
    if mode in ('simple', 'current'):
        return [branch]
    raise ValueError


def git_rule(root, opts, args):
    if '--no-verify' in args:
        return Decision('deny', 'Нельзя обходить проверки Git')
    if args[:1] != ['push']:
        return None
    args = args[1:]
    if any(a in ('--force', '--mirror', '--all', '--branches') or a.startswith('+') or
           re.fullmatch(r'-[a-zA-Z]*f[a-zA-Z]*', a) for a in args):
        return Decision('deny', 'Запрещена принудительная или массовая отправка веток')
    refs, remote = [], None
    remaining = iter(args)
    for arg in remaining:
        if arg == '--':
            refs.extend(remaining)
            break
        if arg == '--repo':
            remote = next(remaining, '')
        elif arg.startswith('--repo='):
            remote = arg.split('=', 1)[1]
        elif arg in ('-o', '--push-option', '--receive-pack', '--exec'):
            next(remaining, None)
        elif not arg.startswith('-'):
            refs.append(arg)
    if remote is None and refs:
        remote = refs.pop(0)
        if remote.removeprefix('refs/heads/') in ('develop', 'main'):
            return Decision('deny', 'Защищённые ветки develop/main изменяются только через PR')
    paths, overrides = opts
    try:
        branch = None
        if not refs or 'HEAD' in refs:
            branch = git_read(root, paths, 'symbolic-ref', 'HEAD').rstrip('\n').removeprefix('refs/heads/')
        if not refs:
            refs = implicit_push(root, paths, overrides, remote, branch)
        targets = [a.rsplit(':', 1)[-1].removeprefix('refs/heads/') for a in refs]
        if 'HEAD' in targets:
            if not branch:
                raise ValueError
            targets.append(branch)
    except (OSError, ValueError, subprocess.SubprocessError):
        return Decision('deny', 'Не удалось определить цель отправки Git')
    if any(a.startswith('+') or '*' in a for a in refs):
        return Decision('deny', 'Запрещена принудительная или массовая отправка веток')
    if any(t in ('develop', 'main', '') or '*' in t or '$' in t for t in targets):
        return Decision('deny', 'Защищённые ветки develop/main изменяются только через PR')
    findings = privacy.outgoing(root, paths, privacy.push_sources(refs))
    if findings:
        return Decision('deny', privacy_reason('отправляемых коммитах', findings))
    if any(a.partition('=')[0] == '--force-with-lease' for a in args):
        if all(t.startswith('feature/') for t in targets if t != 'HEAD'):
            return Decision('confirm', 'Подтвердите перезапись feature/* с проверкой исходной ревизии')
        return Decision('deny', 'Перезапись разрешена только для feature/* после подтверждения')
    return None


def privacy_reason(scope, findings):
    path, categories = findings[0]
    return f'Личные данные в {scope} ({path}: {", ".join(categories)}); используйте ~ или плейсхолдер'


def policy_rule(root, exe, args, workspace, opts):
    if exe == 'git':
        return git_rule(root, opts, args)
    if exe == 'gh' and args[:2] == ['pr', 'merge']:
        flags = {a.partition('=')[0] for a in args}
        if flags & {'--admin', '--rebase', '-r'} or not flags & {'--merge', '--squash', '-m', '-s'}:
            return Decision('deny', 'Требуется явный метод слияния без --rebase и --admin')
        revisions = []
        for index, arg in enumerate(args):
            flag, equal, value = arg.partition('=')
            if flag == '--match-head-commit':
                revisions.append(args[index + 1] if not equal and index + 1 < len(args) else value)
        release = bool(flags & {'--merge', '-m'})
        if release and flags & {'--squash', '-s'}:
            return Decision('deny', 'Укажите один метод слияния')
        if not release or revisions:
            if len(revisions) != 1 or not re.fullmatch('[0-9a-f]{40}', revisions[0]):
                return Decision('deny', 'Требуется одна полная ревизия --match-head-commit')
            try:
                head = git_read(workspace, [], 'rev-parse', '--verify', 'HEAD').strip()
                branch = git_read(workspace, [], 'symbolic-ref', '--short', 'HEAD').strip()
            except subprocess.CalledProcessError:
                return Decision('deny', 'Не подтверждены ветка и ревизия проекта')
            if head != revisions[0]:
                return Decision('deny', 'Проверенная ревизия не совпадает с HEAD проекта')
            if not (branch == 'develop' if release else branch.startswith('feature/')):
                return Decision('deny', 'Ветка проекта не соответствует методу слияния')
        if release:
            return Decision('confirm', 'Только релизный PR develop -> main, AGENTS.md §7.6')
        return working_pr(workspace, args, branch, head)
    if exe == 'rm':
        flags = ''.join(a[1:] for a in args if re.fullmatch(r'-[a-zA-Z]+', a))
        if ('f' in flags or '--force' in args) and ('r' in flags.lower() or '--recursive' in args):
            for arg in args:
                if arg.startswith('-'):
                    continue
                path = (root / arg).resolve()
                if '$' in arg or arg.startswith(('~', '`')) or not (workspace in path.parents or Path('/tmp') in path.parents):
                    return Decision('confirm', 'Проверьте путь рекурсивного удаления')
    return None


def before(event: Event, policy: dict) -> Decision:
    try:
        commands = list(segments(event.command))
    except ValueError:
        return Decision('confirm' if event.can_confirm else 'deny', 'Не удалось разобрать команду оболочки')
    directory = event.directory
    paths = set()
    confirmations = []
    piped_literal = False
    background_matrix = False
    with session(event) as state:
        for words, separator in commands:
            env, sudo_stdin, exe, args = unwrap(words)
            opts = []
            commit_args = None
            if exe == 'gh':
                while args and args[0].startswith('-'):
                    option = args.pop(0)
                    if option in ('-R', '--repo', '--hostname') and args:
                        args.pop(0)
                if args[:1] == ['pr'] and len(args) > 1 and args[1].startswith('-'):
                    if 'merge' in args[2:]:
                        return Decision('deny', 'Укажите параметры слияния после gh pr merge')
            elif exe == 'git':
                opts, args = git_args(args)
            prefix = words[:len(words) - len(args)]
            if exe == 'git' and args[:1] == ['commit']:
                commit_args = list(args)
                args = list(without_text(args, ('-m', '--message')))
            elif exe == 'gh' and args[:2] in (['pr', 'create'], ['pr', 'edit']):
                args = list(without_text(args, ('--title', '--body', '-t', '-b')))
            if (leaks(prefix) or (exe not in ('rg', 'grep') and leaks(args)) or
                    (sudo_stdin and (piped_literal or here_literal(words)))):
                return Decision('deny', 'Передайте секрет через защищённый файл или stdin')
            if commit_args is not None:
                findings = privacy.staged(directory, opts[0], commit_args)
                if findings:
                    return Decision('deny', privacy_reason('индексе коммита', findings))
                rule = None
            if exe == 'gh' and args[:2] == ['pr', 'merge'] and (prefix != ['gh'] or env or len(commands) != 1):
                return Decision('deny', 'Для слияния требуется отдельная команда gh без обёрток и переопределений')
            piped_literal = separator.startswith('|') and not separator.startswith('||') and prints_literal(exe, args)
            if exe == 'cd' and args and separator.strip() not in ('||', '|', '&'):
                target = (directory / args[-1]).resolve()
                if target.is_dir() or separator.strip() == '&&':
                    directory = target
            rule = policy_rule(directory, exe, args, event.root, opts)
            if rule:
                if rule.action == 'deny':
                    return rule
                confirmations.append(rule.reason)
            if exe == 'cold_boot.sh' or (exe == 'bash' and args and Path(args[0]).name == 'cold_boot.sh'):
                args = [*args, '--work-dir', env.get('WORK_DIR') or env.get('TMPDIR') or '/tmp']
            run = heavy(exe, args)
            if exe in ('mkdir', 'mktemp') or run:
                candidates = [*args, env.get('TMPDIR', ''), env.get('WORK_DIR', '')]
                if exe == 'mktemp' and args and not args[-1].startswith('-'):
                    temp = env.get('TMPDIR') or os.environ.get('TMPDIR') or '/tmp'
                    if '-t' in args or '--tmpdir' in args or '-dt' in args or '-td' in args:
                        candidates.append(str(Path(temp) / args[-1]))
                for arg in candidates:
                    match = re.fullmatch(r'(?:--[\w-]+=)?/tmp/((?:gowave-|podman-e2e-|cold-boot-)[\w.-]+)(?:/.*)?', arg)
                    if match:
                        paths.add(match[1])
            if run:
                risk = resource_rule(directory, args, env, policy, state.get('baseline', {}))
                if risk:
                    level, message = risk
                    if level == 'deny':
                        return Decision('deny', message)
                    confirmations.append(message)
                if matrix(args):
                    if background_matrix:
                        return Decision('deny', 'Повторный запуск матрицы Podman в одной команде')
                    background_matrix = separator.strip() == '&'
        reason = '; '.join(dict.fromkeys(confirmations))
        if confirmations and not event.can_confirm:
            return Decision('deny', reason)
        if paths:
            state['tempPaths'] = sorted(paths.union(state.get('tempPaths', [])))
        state['commandsRun'] = True
    return Decision('confirm', reason) if confirmations else Decision('pass')
