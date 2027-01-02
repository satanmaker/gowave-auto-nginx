"""Выявление литеральных секретов без возврата их значений."""

import re


_SECRET_FLAGS = {'--password', '--token', '--secret', '--api-key'}
_SECRET_NAME = re.compile(r'(?:\w+_)?(?:SECRET_KEY|PASSWORD|TOKEN|API_KEY|PRIVATE_KEY|SECRET)')


def literal(value: str) -> bool:
    return bool(value and not re.fullmatch(r'(?:\$(?:\w+|\{\w+\}))+', value))


def leaks(words: list[str]) -> bool:
    for i, word in enumerate(words):
        key, sep, value = word.partition('=')
        if key in _SECRET_FLAGS:
            if not sep and i + 1 < len(words):
                value = words[i + 1]
            if literal(value):
                return True
        if sep and _SECRET_NAME.fullmatch(key) and literal(value):
            return True
        if any(literal(token) for token in re.findall(r'Authorization:\s*Bearer\s+(\S+)', word, re.I)):
            return True
        if re.search(r'-----BEGIN [A-Z ]*PRIVATE KEY-----', word):
            return True
    return False


def here_literal(words: list[str]) -> bool:
    for i, word in enumerate(words):
        if '<<<' in word:
            value = word.split('<<<', 1)[1] or next(iter(words[i + 1:i + 2]), '')
            if literal(value):
                return True
    return False


def prints_literal(exe: str, args: list[str]) -> bool:
    if exe not in ('echo', 'printf'):
        return False
    if exe == 'printf' and args and args[0] == '--':
        args = args[1:]
    if exe == 'printf' and args and re.fullmatch(r'(?:%s|\\n|\n)+', args[0]):
        args = args[1:]
    elif exe == 'echo' and args and re.fullmatch(r'-[neE]+', args[0]):
        args = args[1:]
    return any(map(literal, args))
