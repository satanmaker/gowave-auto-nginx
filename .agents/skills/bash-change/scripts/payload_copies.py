#!/usr/bin/env python3
"""Locate Bash definitions in product scripts, including streamed heredocs."""

import argparse
import re
import sys
from collections.abc import Iterator
from pathlib import Path


# Product scripts close multiline functions at the declaration's indentation.
HEADER = re.compile(
    r"^(?P<indent>[ \t]*)(?P<keyword>function[ \t]+)?(?P<name>[a-zA-Z_]\w*)"
    r"[ \t]*(?P<args>\([ \t]*\))?[ \t]*(?P<open>[{(]|$)"
)
HEREDOC = re.compile(r"(?<!<)<<-?\s*['\"]?([A-Za-z_]\w*)['\"]?")


def _scopes(lines: list[str], first: int, stop: int) -> Iterator[list[int]]:
    """Keep braces in nested payloads, Python and config data out of their parent."""
    scope = []
    index = first
    while index < stop:
        scope.append(index)
        line = lines[index]
        index += 1
        if line.lstrip().startswith('#'):
            continue
        match = HEREDOC.search(line)
        if match:
            delimiter = match.group(1)
            end = next((i for i in range(index, stop) if lines[i].strip() == delimiter), None)
            if end is not None:
                if not re.search(r'\bpython[23]?\b', line[:match.start()]):
                    yield from _scopes(lines, index, end)
                index = end + 1
    yield scope


def _definitions(lines: list[str], scope: list[int], name: str | None) -> Iterator[tuple[int, int, str, str]]:
    for pos, start in enumerate(scope):
        match = HEADER.match(lines[start])
        if not match or not (match['keyword'] or match['args']):
            continue
        if name is not None and match['name'] != name:
            continue
        indent = match['indent']
        opening = match['open']
        if not opening:
            pos += 1
            if pos == len(scope):
                continue
            opening = lines[scope[pos]].strip()
            if opening not in ('{', '('):
                continue
        close = '}' if opening == '{' else ')'
        end = scope[pos]
        if not lines[end].rstrip().endswith(close):
            for i in range(pos + 1, len(scope)):
                end = scope[i]
                if lines[end].rstrip() == indent + close:
                    break
            else:
                continue
        body = '\n'.join(line.removeprefix(indent) for line in lines[start:end + 1])
        yield start + 1, end + 1, match['name'], body


def copies(root: Path, name: str | None = None) -> Iterator[tuple[Path, int, int, str, str]]:
    """Yield absolute path, inclusive 1-based range, name and normalized definition."""
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise NotADirectoryError(root)
    for pattern in ('*.sh', 'modules/*.sh', 'assets/**/*.sh'):
        for path in sorted(root.glob(pattern)):
            if not path.is_file() or not path.resolve().is_relative_to(root):
                continue
            lines = path.read_text(encoding='utf-8').splitlines()
            scopes = _scopes(lines, 0, len(lines))
            for definition in sorted(item for scope in scopes for item in _definitions(lines, scope, name)):
                yield (path, *definition)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('name', metavar='NAME')
    parser.add_argument('--root', type=Path, default=Path.cwd(), metavar='DIR')
    parser.add_argument('--expect', type=int, metavar='N')
    parser.add_argument('--require-identical', action='store_true')
    args = parser.parse_args()
    try:
        root = args.root.resolve()
        found = list(copies(root, args.name))
    except (OSError, UnicodeError) as error:
        parser.error(str(error))
    for path, start, end, _, _ in found:
        print(f'{path.relative_to(root)}:{start}-{end}')
    identical = len({body for *_, body in found}) <= 1
    print(f"{args.name}: copies={len(found)} identical={'yes' if identical else 'no'}")
    if args.expect is not None and args.expect != len(found):
        print(f'expected {args.expect} copies, found {len(found)}', file=sys.stderr)
        return 1
    if args.require_identical and not identical:
        print('normalized function bodies differ', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
