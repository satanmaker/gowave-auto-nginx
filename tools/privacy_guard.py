#!/usr/bin/env python3
"""Экран личных данных в файлах и индексе Git без вывода найденных значений."""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.agents' / 'hooks'))
from core import privacy  # noqa: E402


def report(findings, stream=None):
    target = stream or sys.stdout
    for path, categories in findings:
        print(f"{path}: {', '.join(categories)}", file=target)
    return 1 if findings else 0


def audit(root, staged=False):
    if staged:
        return report(privacy.staged(root, ()))
    return report(privacy.tree(root))


def self_check():
    with tempfile.TemporaryDirectory(prefix='gowave-privacy-guard-') as directory:
        root = Path(directory)
        clean = root / 'clean.txt'
        clean.write_text('bin = "~/.local/bin/xray"\npath = "/' + 'home/user/project"\n', encoding='utf-8')
        leak = root / 'leak.txt'
        leak.write_text('path = "/' + 'home/outsider/work"\nmail = "sample.user@' + 'gmail.com"\n', encoding='utf-8')
        for mode in ([], ['--staged']):
            command = [sys.executable, str(Path(__file__).resolve()), '--root', str(root), *mode]
            done = subprocess.run(command, capture_output=True, text=True, timeout=20)
            if mode == ['--staged']:
                if done.returncode != 0:
                    print('PRIVACY-GUARD SELF-CHECK: FAIL: staged outside repo', file=sys.stderr)
                    return 1
                continue
            if done.returncode != 1 or 'домашний путь' not in done.stdout or 'outsider' in done.stdout:
                print('PRIVACY-GUARD SELF-CHECK: FAIL: leak not reported safely', file=sys.stderr)
                return 1
        clean.rename(root / 'clean.txt.bak')
        leak.unlink()
        done = subprocess.run([sys.executable, str(Path(__file__).resolve()), '--root', str(root)],
                              capture_output=True, text=True, timeout=20)
        if done.returncode != 0:
            print('PRIVACY-GUARD SELF-CHECK: FAIL: clean tree rejected', file=sys.stderr)
            return 1
        env = dict(os.environ, HOME='/home/' + 'privateacct')
        probe = root / 'probe.txt'
        probe.write_text('account = "' + 'privateacct"\n', encoding='utf-8')
        done = subprocess.run([sys.executable, str(Path(__file__).resolve()), '--root', str(root)],
                              capture_output=True, text=True, timeout=20, env=env)
        if done.returncode != 1 or 'privateacct' in done.stdout:
            print('PRIVACY-GUARD SELF-CHECK: FAIL: account name not detected safely', file=sys.stderr)
            return 1
        probe.unlink()
        repo = root / 'repo'
        repo.mkdir()
        subprocess.run(['git', 'init', '-q', '-b', 'feature/sample', str(repo)], check=True, timeout=10)
        subprocess.run(['git', '-C', str(repo), 'config', 'user.name', 'sample'], check=True, timeout=10)
        subprocess.run(['git', '-C', str(repo), 'config', 'user.email', 'sample@users.noreply.github.com'],
                       check=True, timeout=10)
        target = repo / 'notes.txt'
        sample_home = '/' + 'home/' + 'sample'
        target.write_text('clean\n', encoding='utf-8')
        subprocess.run(['git', '-C', str(repo), 'add', 'notes.txt'], check=True, timeout=10)
        done = subprocess.run([sys.executable, str(Path(__file__).resolve()), '--root', str(repo), '--staged'],
                              capture_output=True, text=True, timeout=20, env={**os.environ, 'HOME': sample_home})
        if done.returncode != 0:
            print('PRIVACY-GUARD SELF-CHECK: FAIL: clean index rejected', file=sys.stderr)
            return 1
        target.write_text('path ' + sample_home + '/notes\n', encoding='utf-8')
        subprocess.run(['git', '-C', str(repo), 'add', 'notes.txt'], check=True, timeout=10)
        done = subprocess.run([sys.executable, str(Path(__file__).resolve()), '--root', str(repo), '--staged'],
                              capture_output=True, text=True, timeout=20, env={**os.environ, 'HOME': sample_home})
        if done.returncode != 1 or 'домашний путь' not in done.stdout or 'sample/notes' in done.stdout:
            print('PRIVACY-GUARD SELF-CHECK: FAIL: staged leak not detected safely', file=sys.stderr)
            return 1
    print('PRIVACY-GUARD SELF-CHECK: PASS')
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--staged', action='store_true')
    parser.add_argument('--self-check', action='store_true')
    args = parser.parse_args(argv)
    if args.self_check:
        return self_check()
    return audit(args.root.resolve(), staged=args.staged)


if __name__ == '__main__':
    raise SystemExit(main())
