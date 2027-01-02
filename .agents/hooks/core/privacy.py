"""Поиск личных путей, учётных записей и адресов почты без раскрытия значений."""

import re
import subprocess
from pathlib import Path


_ALLOWED_HOME = frozenset({'podman-rootful', 'user', 'username', 'example'})
_SERVICE_ACCOUNTS = frozenset({'root', 'runner', 'ubuntu', 'admin', 'user', 'nobody', 'vscode', 'podman'})
_HOME_PATH = re.compile(r'(?<![\w.~-])/(?:home|Users)/([A-Za-z0-9._-]+)(?=/|\b)')
_WINDOWS_PATH = re.compile(r'(?i)\b[A-Z]:\\Users\\([^\\\s"\'`]+)\\')
_PERSONAL_MAIL = re.compile(
    r'(?i)(?<![\w.+-])[\w.+-]+@(?:gmail\.com|googlemail\.com|yandex\.(?:ru|com|by)|ya\.ru|'
    r'mail\.ru|bk\.ru|inbox\.ru|list\.ru|rambler\.ru|outlook\.(?:com|ru)|hotmail\.(?:com|ru)|'
    r'live\.(?:com|ru)|icloud\.com|me\.com|protonmail\.com|proton\.me)\b'
)
_HUNK = re.compile(r'^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@')
_MARKER = '@@@'
_PATCH = '__PATCH__'


def accounts():
    home = Path.home()
    name = home.name
    if home.parent not in (Path('/home'), Path('/Users')) or not re.fullmatch(r'[A-Za-z0-9._-]{2,}', name):
        return ()
    if name.lower() in _SERVICE_ACCOUNTS:
        return ()
    return (name,)


def markers(text, names=()):
    """Категории личных данных в тексте; сами значения не возвращаются."""
    found = []
    if any(name not in _ALLOWED_HOME for name in _HOME_PATH.findall(text)):
        found.append('абсолютный домашний путь')
    if any(name not in _ALLOWED_HOME for name in _WINDOWS_PATH.findall(text)):
        found.append('абсолютный домашний путь Windows')
    if _PERSONAL_MAIL.search(text):
        found.append('личный адрес почты')
    for name in names:
        if re.search(rf'(?<![A-Za-z0-9_.-]){re.escape(name)}(?![A-Za-z0-9_-])', text, re.I):
            found.append('имя локальной учётной записи')
            break
    return found


def _unique(findings):
    seen = set()
    result = []
    for path, categories in findings:
        key = (path, tuple(categories))
        if key not in seen:
            seen.add(key)
            result.append((path, categories))
    return result


def _run(root, opts, command, timeout=4):
    try:
        return subprocess.run(['git', *opts, *command], cwd=root, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, errors='replace', timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None


def patch_findings(patch, names=()):
    """Находки в добавленных строках unified diff как (путь, категории)."""
    result = []
    current = ''
    in_hunk = False
    for raw in patch.splitlines():
        if raw.startswith('diff --git '):
            parts = raw.split(' b/', 1)
            current = parts[-1] if len(parts) == 2 else ''
            in_hunk = False
            continue
        if raw.startswith('+++ '):
            target = raw[4:].strip()
            if target.startswith('b/'):
                current = target[2:]
            elif target == '/dev/null':
                current = ''
            continue
        if raw.startswith('--- '):
            continue
        if _HUNK.match(raw):
            in_hunk = True
            continue
        if not in_hunk or not current:
            continue
        if raw.startswith('+'):
            categories = markers(raw[1:], names)
            if categories:
                result.append((current, categories))
    return result


def commit_message(args, root):
    """Тексты сообщения из аргументов git commit или None."""
    texts = []
    index = 0
    while index < len(args):
        arg = args[index]
        if arg in ('-m', '--message') and index + 1 < len(args):
            texts.append(args[index + 1])
            index += 2
            continue
        if arg.startswith('--message='):
            texts.append(arg.split('=', 1)[1])
        elif arg.startswith('-m') and len(arg) > 2:
            texts.append(arg[2:])
        elif arg in ('-F', '--file') and index + 1 < len(args):
            path = (Path(root) / args[index + 1])
            try:
                texts.append(path.read_text(errors='replace'))
            except OSError:
                pass
            index += 2
            continue
        elif arg.startswith('--file='):
            try:
                texts.append((Path(root) / arg.split('=', 1)[1]).read_text(errors='replace'))
            except OSError:
                pass
        index += 1
    return texts


def staged_all(args):
    for arg in args:
        if arg in ('-a', '--all'):
            return True
        if re.fullmatch(r'-[A-Za-z]+', arg) and 'a' in arg[1:] and not arg.startswith('--'):
            return True
    return False


def staged(root, opts, commit_args=()):
    names = accounts()
    findings = []
    commands = [['diff', '--cached', '--no-color', '--no-ext-diff', '--unified=0',
                 '--src-prefix=a/', '--dst-prefix=b/']]
    if staged_all(commit_args):
        commands.append(['diff', 'HEAD', '--no-color', '--no-ext-diff', '--unified=0',
                         '--src-prefix=a/', '--dst-prefix=b/'])
    for command in commands:
        done = _run(root, opts, command)
        if done is not None and done.returncode == 0:
            findings.extend(patch_findings(done.stdout, names))
    for message in commit_message(commit_args, root):
        categories = markers(message, names)
        if categories:
            findings.append(('сообщение коммита', categories))
    return _unique(findings)


def push_sources(refs):
    sources = []
    for ref in refs:
        if ref.startswith(':'):
            continue
        source = ref.split(':', 1)[0] if ':' in ref else ref
        if source and source not in sources:
            sources.append(source)
    return sources


def outgoing(root, opts, sources):
    names = accounts()
    if not sources:
        return []
    head = _run(root, opts, ['rev-parse', '--verify', '--quiet', 'HEAD'], timeout=2)
    if head is None or head.returncode != 0:
        return []
    revisions = []
    for source in sources:
        check = _run(root, opts, ['rev-parse', '--verify', '--quiet', f'{source}^{{commit}}'], timeout=2)
        if check is not None and check.returncode == 0:
            revisions.append(source)
    if not revisions:
        return []
    tips = set()
    for source in revisions:
        check = _run(root, opts, ['rev-parse', '--verify', '--quiet', f'{source}^{{commit}}'], timeout=2)
        if check is not None and check.returncode == 0:
            tips.add(check.stdout.strip())
    excluded = []
    refs = _run(root, opts, ['for-each-ref', '--format=%(objectname) %(refname)', 'refs/heads', 'refs/tags'], timeout=2)
    if refs is not None and refs.returncode == 0:
        for row in refs.stdout.splitlines():
            sha, _, ref = row.partition(' ')
            if ref and sha not in tips:
                excluded.append(ref)
    listing = _run(root, opts, ['rev-list', *revisions, '--not', '--remotes', *excluded], timeout=5)
    if listing is None:
        raise TimeoutError
    if listing.returncode != 0:
        return []
    commits = [item for item in listing.stdout.split() if item]
    findings = []
    for start in range(0, len(commits), 64):
        chunk = commits[start:start + 64]
        done = _run(root, opts, ['log', '--no-walk=unsorted', '--no-color', '--no-ext-diff', '--unified=0',
                                 f'--format={_MARKER}%H%n%B%n{_PATCH}', '-p', *chunk], timeout=5)
        if done is None:
            raise TimeoutError
        if done.returncode != 0:
            continue
        sections = done.stdout.split(_MARKER)
        for section in sections[1:]:
            sha, _, rest = section.partition('\n')
            message, _, patch = rest.partition(_PATCH)
            categories = markers(message, names)
            if categories:
                findings.append((f'сообщение коммита {sha[:8]}', categories))
            findings.extend(patch_findings(patch, names))
    return _unique(findings)


def tree_files(root):
    done = _run(root, (), ['ls-files', '-z', '--cached', '--others', '--exclude-standard'], timeout=5)
    if done is not None and done.returncode == 0:
        return sorted({item for item in done.stdout.split('\0') if item})
    skipped = {'.git', 'artifacts', '__pycache__', 'node_modules'}
    files = []
    for path in Path(root).rglob('*'):
        if not path.is_file():
            continue
        relative = path.relative_to(root)
        if any(part in skipped for part in relative.parts):
            continue
        files.append(str(relative))
    return sorted(files)


def tree(root, extra_names=()):
    names = tuple(dict.fromkeys((*accounts(), *extra_names)))
    findings = []
    for relative in tree_files(root):
        path = Path(root) / relative
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if b'\0' in data[:8000]:
            continue
        categories = markers(data.decode('utf-8', 'replace'), names)
        if categories:
            findings.append((relative, categories))
    return _unique(findings)
