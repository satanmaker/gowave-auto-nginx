"""Проверка рабочего PR без изменения состояния GitHub."""

import hashlib
import json
import os
import re
import subprocess
import time
from pathlib import Path
from urllib.parse import quote

from .events import Decision


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def verify_reports(run, repo, number, branch, head, target, base):
    git_dir = Path(run('git', 'rev-parse', '--absolute-git-dir').decode().rstrip('\n')).resolve(strict=True)
    directory = git_dir / 'merge-gate' / number / head / base
    previous = None
    reviewers = set()
    for role in ('ci', 'acceptance', 'openspec', 'quality'):
        path = directory / f'{role}.json'
        if path.resolve(strict=True) != path or not path.is_file() or path.stat().st_size > 65536:
            raise ValueError
        raw = path.read_bytes()
        report = json.loads(raw, object_pairs_hook=unique_object)
        if (report['pr'] != [repo, number, branch, head, target, base] or report['role'] != role
                or not isinstance(report['evidence'], str) or not report['evidence'].strip()):
            raise ValueError
        if role in ('ci', 'acceptance'):
            if type(report['exit']) is not int or report['exit'] != 0:
                raise ValueError
        else:
            reviewer = report['reviewer'].strip().casefold()
            if not reviewer or reviewer in reviewers or report['verdict'] != 'approved':
                raise ValueError
            reviewers.add(reviewer)
            if role == 'quality' and report['openspec_sha256'] != previous:
                raise ValueError
            previous = hashlib.sha256(raw).hexdigest()


def working_pr(workspace, args, branch, head):
    deadline = time.monotonic() + 8

    def run(*command, data=b''):
        return subprocess.run(command, cwd=workspace, input=data, capture_output=True, check=True,
                              timeout=max(0.01, deadline - time.monotonic()),
                              env=dict(os.environ, GH_PROMPT_DISABLED='1', GH_HOST='github.com')).stdout

    def deny(reason):
        return Decision('deny', reason)

    release = branch == 'develop'
    method = ['--merge'] if release else ['--squash', '--delete-branch']
    if (len(args) != 7 + len(method) or not re.fullmatch('[1-9][0-9]*', args[2]) or
            args[3:-3] != [*method, '--repo'] or
            not re.fullmatch(r'[a-zA-Z0-9_-]+/[a-zA-Z0-9_-][a-zA-Z0-9_.-]*', args[-3]) or
            args[-2:] != ['--match-head-commit', head]):
        if release:
            return deny('Требуются номер релизного PR, --merge --repo и --match-head-commit')
        return deny('Требуются номер рабочего PR, --squash --delete-branch --repo и --match-head-commit')
    number, repo = args[2], args[-3]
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
                or not (target == 'main' if release else target == 'develop' or target.startswith('feature/'))
                or not re.fullmatch('[0-9a-f]{40}', base) or pr['mergeStateStatus'] != 'CLEAN'):
            return deny('PR не готов: проверьте состояние, источник, цель и ревизии')
        if release:
            return Decision('confirm', 'Только релизный PR develop -> main, AGENTS.md §7.6')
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
        try:
            verify_reports(run, repo, number, branch, head, target, base)
        except (OSError, RuntimeError, ValueError, KeyError, TypeError, AttributeError):
            return deny('Нет полного комплекта успешных местных проверок и двух независимых ревью')
        if json.loads(run('gh', 'pr', 'view', number, '--repo', repo, '--json', fields)) != pr:
            return deny('PR изменился при проверке')
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
        return deny('Не подтверждены правила GitHub или ревизии PR')
    return None
