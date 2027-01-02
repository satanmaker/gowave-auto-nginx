"""Проверка рабочего PR без изменения состояния GitHub."""

import base64
import hashlib
import json
import os
import re
import subprocess
import time
from pathlib import Path
from urllib.parse import quote

from .events import Decision


TRUST = Path('/etc/gowave/merge-gate')
ROLES = ('ci', 'acceptance', 'openspec', 'quality')


def verify_reports(run, repo, number, branch, head, target, base):
    directory = TRUST / repo / number / head / base
    for folder in (directory, *directory.parents):
        info = folder.lstat()
        if folder.is_symlink() or info.st_uid or info.st_mode & 0o022:
            raise ValueError
    keys = set()
    previous = '-'
    for role in ROLES:
        signers = TRUST / f'{role}.allowed'
        signature = directory / f'{role}.sig'
        report = directory / f'{role}.txt'
        for path in (signers, signature, report):
            info = path.lstat()
            if (not path.is_file() or path.is_symlink() or info.st_uid or info.st_mode & 0o022
                    or not 0 < info.st_size <= 65536):
                raise ValueError
        owner, algorithm, key = signers.read_text().split()
        public_key = base64.b64decode(key, validate=True)
        if owner != role or algorithm != 'ssh-ed25519' or public_key in keys:
            raise ValueError
        keys.add(public_key)
        content = report.read_bytes()
        prefix = f'gowave-v1 {repo} {number} {branch} {head} {target} {base} {role} pass {previous}\n'
        if not content.startswith(prefix.encode()) or not content[len(prefix.encode()):].strip():
            raise ValueError
        run('/usr/bin/ssh-keygen', '-Y', 'verify', '-f', str(signers), '-I', role,
            '-n', 'gowave-merge-v1', '-s', str(signature), data=content)
        if role == 'openspec':
            previous = hashlib.sha256(content).hexdigest()


def working_pr(workspace, args, branch, head):
    deadline = time.monotonic() + 8

    def run(*command, data=b''):
        return subprocess.run(command, cwd=workspace, input=data, capture_output=True, check=True,
                              timeout=max(0.01, deadline - time.monotonic()),
                              env=dict(os.environ, GH_PROMPT_DISABLED='1', GH_HOST='github.com')).stdout

    def deny(reason):
        return Decision('deny', reason)

    if (len(args) != 9 or not re.fullmatch('[1-9][0-9]*', args[2]) or
            args[3:6] != ['--squash', '--delete-branch', '--repo'] or
            not re.fullmatch(r'[a-zA-Z0-9_-]+/[a-zA-Z0-9_-][a-zA-Z0-9_.-]*', args[6]) or
            args[7:] != ['--match-head-commit', head]):
        return deny('Требуются номер рабочего PR, --squash --delete-branch --repo и --match-head-commit')
    number, repo = args[2], args[6]
    try:
        origin = run('git', 'remote', 'get-url', 'origin').decode().strip().removesuffix('.git')
        if origin not in (f'https://github.com/{repo}', f'git@github.com:{repo}', f'ssh://git@github.com/{repo}'):
            return deny('Репозиторий PR не совпадает с origin')
        if run('git', 'status', '--porcelain', '-uall'):
            return deny('Для слияния нужна чистая рабочая копия')
        fields = 'state,isDraft,isCrossRepository,headRefName,headRefOid,baseRefName,baseRefOid,mergeStateStatus'
        pr = json.loads(run('gh', 'pr', 'view', number, '--repo', repo, '--json', fields))
        target, base = pr['baseRefName'], pr['baseRefOid']
        if (pr['state'] != 'OPEN' or pr['isDraft'] is not False or pr['isCrossRepository'] is not False
                or pr['headRefName'] != branch or pr['headRefOid'] != head or target == branch
                or not (target == 'develop' or target.startswith('feature/'))
                or not re.fullmatch('[0-9a-f]{40}', base) or pr['mergeStateStatus'] != 'CLEAN'):
            return deny('PR не готов: проверьте состояние, источник, цель и ревизии')
        run('git', 'merge-base', '--is-ancestor', base, head)
        ref = quote(target, safe='')
        rules = json.loads(run('gh', 'api', '--paginate', '--slurp', f'repos/{repo}/rules/branches/{ref}'))
        if not rules or not isinstance(rules, list) or not all(isinstance(page, list) for page in rules):
            raise ValueError
        required = set()
        for page in rules:
            for rule in page:
                if rule['type'] == 'required_status_checks':
                    required.update(item['context'] for item in rule['parameters']['required_status_checks'])
        protection = json.loads(run('gh', 'api', f'repos/{repo}/branches/{ref}'))
        if protection['commit']['sha'] != base or protection['name'] != target:
            return deny('Целевая ветка изменилась')
        if protection['protected'] is True:
            required.update(protection['protection']['required_status_checks']['contexts'])
        elif protection['protected'] is not False:
            raise ValueError
        if required:
            checks = json.loads(run('gh', 'pr', 'checks', number, '--repo', repo, '--required',
                                    '--json', 'name,state'))
            if (not required.issubset({item['name'] for item in checks}) or
                    any(item['state'] != 'SUCCESS' for item in checks)):
                return deny('Нет успешных обязательных статусов цели')
        verify_reports(run, repo, number, branch, head, target, base)
        if json.loads(run('gh', 'pr', 'view', number, '--repo', repo, '--json', fields)) != pr:
            return deny('PR изменился при проверке')
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
        return deny('Не подтверждены правила GitHub, ревизии или подписанные результаты CI, приёмки и ревью')
    return None
